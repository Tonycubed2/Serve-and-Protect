using System.Text.Json;

namespace ServeAndProtect.Core;

/// <summary>Where a Quarantine window row came from.</summary>
public enum QuarantineSource
{
    StartupEntry,
    Service,
    Certificate,
    Setting,
    NetworkBlock,
    DefenderThreat,
    WaitingInstall,
    Banned,

    /// <summary>A scheduled task that was disabled or removed until the person reviews it.</summary>
    ScheduledTask,

    /// <summary>A blocked program, registry change or other held finding that is not a quarantined file.</summary>
    HeldChange,
}

/// <summary>The words the Quarantine window and the service use for what happened to an item.</summary>
public static class QuarantineStatus
{
    public const string Quarantined = "Quarantined";
    public const string Blocked = "Blocked";
    public const string Waiting = "Waiting for your answer";
    public const string TimedOut = "Timed out, kept blocked";
    public const string Unanswered = "Not answered, kept blocked";
    public const string Allowed = "Allowed";
    public const string AllowedOnce = "Allowed this one time";
    public const string Banned = "Banned and deleted";
    public const string Kept = "Kept";
    public const string Undone = "Install undone";
    public const string DefenderQuarantined = "Quarantined by Defender";
    public const string DefenderRemoved = "Removed by Defender";
    public const string DefenderOther = "Detected by Defender";
    public const string DefenderRestored = "Restored through Defender";
}

/// <summary>What the person can ask for on a row. Sent over the pipe as these exact strings.</summary>
public static class QuarantineActions
{
    /// <summary>Put it back and remember the decision (trust list).</summary>
    public const string Allow = "allow";

    /// <summary>Put it back for now. Nothing is remembered; the next time it changes something it is checked or asked about again.</summary>
    public const string AllowOnce = "allow-once";

    /// <summary>Delete the file for good and remember it as banned, by hash.</summary>
    public const string Ban = "ban";

    /// <summary>Undo the install that was running when something was found.</summary>
    public const string UndoInstall = "undo-install";

    /// <summary>Leave the install as it is.</summary>
    public const string KeepInstall = "keep-install";

    /// <summary>The person has seen a missed block and wants it to stay blocked. It remains in Quarantine.</summary>
    public const string KeepBlocked = "keep-blocked";

    public static bool IsKnown(string? action) =>
        action is Allow or AllowOnce or Ban or UndoInstall or KeepInstall or KeepBlocked;
}

/// <summary>One row of the Quarantine window.</summary>
public sealed class QuarantineEntry
{
    public string Id { get; set; } = "";
    public QuarantineSource Source { get; set; }
    public DateTimeOffset When { get; set; }

    /// <summary>What it is, in a few words ("Startup entry: Steam").</summary>
    public string What { get; set; } = "";

    public string Path { get; set; } = "";

    /// <summary>Why it was quarantined or blocked.</summary>
    public string Reason { get; set; } = "";

    /// <summary>"You", "AI (provider)", "Windows Defender", "Not decided yet".</summary>
    public string DecidedBy { get; set; } = "";

    /// <summary>One of <see cref="QuarantineStatus"/>.</summary>
    public string Status { get; set; } = QuarantineStatus.Quarantined;

    /// <summary>The Defender threat name, for Defender rows. A restore must be confirmed against this name.</summary>
    public string? ThreatName { get; set; }

    /// <summary>The file "Ban and delete" would delete, shown in the confirmation. Null when there is no file.</summary>
    public string? DeletePath { get; set; }

    public List<string> Actions { get; set; } = new();

    /// <summary>Malware Defender found, a program that was blocked or banned: shown in red and listed first.</summary>
    public bool IsThreat { get; set; }

    /// <summary>How many times the same thing was recorded. Repeats are merged into this one row.</summary>
    public int Count { get; set; } = 1;
}

/// <summary>Which rows the Quarantine window shows.</summary>
public enum QuarantineFilter
{
    ThreatsOnly,
    WaitingForAnswer,
    Everything,
}

/// <summary>What the Quarantine window shows, in what order, and how a path is written so it can be read.</summary>
public static class QuarantineView
{
    public static string FilterName(QuarantineFilter filter) => filter switch
    {
        QuarantineFilter.ThreatsOnly => "Threats only",
        QuarantineFilter.WaitingForAnswer => "Waiting for answer",
        _ => "Everything",
    };

    /// <summary>Still needs the person: an open question, a timed-out prompt, or a window that closed without a choice.</summary>
    public static bool NeedsReview(QuarantineEntry item) =>
        item.Status is QuarantineStatus.Waiting or QuarantineStatus.TimedOut or QuarantineStatus.Unanswered;

    /// <summary>
    /// The default Quarantine view: threats, open questions, and held scheduled tasks or other blocks
    /// (including ones the person already chose to keep blocked).
    /// </summary>
    public static bool ShowByDefault(QuarantineEntry item) =>
        item.IsThreat
        || NeedsReview(item)
        || (item.Source is QuarantineSource.ScheduledTask or QuarantineSource.HeldChange
            && item.Status is QuarantineStatus.Blocked or QuarantineStatus.Quarantined);

    /// <summary>
    /// Threats only: malware, blocked programs, missed blocks and anything still waiting for you.
    /// Waiting for answer: only the open and missed questions. Everything: all rows.
    /// Questions come first, then threats, then newest first.
    /// </summary>
    public static List<QuarantineEntry> Apply(IEnumerable<QuarantineEntry> entries, QuarantineFilter filter)
    {
        var kept = filter switch
        {
            QuarantineFilter.ThreatsOnly => entries.Where(ShowByDefault),
            QuarantineFilter.WaitingForAnswer => entries.Where(NeedsReview),
            _ => entries,
        };
        return kept
            .OrderByDescending(NeedsReview)
            .ThenByDescending(item => item.IsThreat)
            .ThenByDescending(item => item.When)
            .ToList();
    }

    /// <summary>A threat is Defender malware, a program blocked from the network, or a banned file.</summary>
    public static bool IsThreatSource(QuarantineSource source) =>
        source is QuarantineSource.DefenderThreat or QuarantineSource.NetworkBlock or QuarantineSource.Banned;

    /// <summary>
    /// A path shortened so it fits: the user profile becomes "~" and the middle is cut with "…".
    /// The file name is never cut.
    /// </summary>
    public static string WhereText(string? path, int max = 64)
    {
        if (string.IsNullOrWhiteSpace(path))
            return "";
        var text = path.Trim();
        var cut = text.IndexOf(@"\Users\", StringComparison.OrdinalIgnoreCase);
        if (cut == 2 && text[1] == ':')
        {
            var afterUsers = text.IndexOf('\\', cut + 7);
            if (afterUsers > 0)
                text = "~" + text[afterUsers..];
        }

        if (text.Length <= max)
            return text;
        var slash = text.LastIndexOf('\\');
        if (slash < 0)
            return text[..(max - 1)] + "…";
        var file = text[slash..];
        var head = Math.Max(8, max - file.Length - 1);
        return (head >= slash ? text[..slash] : text[..head] + "…") + file;
    }

    /// <summary>"vodka-launcher.exe", or the whole text when it is not a path.</summary>
    public static string NameOf(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return "";
        var slash = path.TrimEnd('\\').LastIndexOf('\\');
        return slash >= 0 ? path.TrimEnd('\\')[(slash + 1)..] : path;
    }
}

/// <summary>
/// Windows Defender's own programs. They are the ones that find and remove malware, so they are never an install,
/// never a suspect, and never blocked or quarantined by Serve and Protect.
/// </summary>
public static class DefenderComponents
{
    private static readonly string[] Folders =
    {
        @"\microsoft\windows defender\",
        @"\windows defender\",
        @"\windows defender advanced threat protection\",
        @"\windowsapps\microsoft.sechealthui_",
        @"\windows\system32\securityhealth",
    };

    private static readonly string[] Names =
    {
        "msmpeng.exe", "nissrv.exe", "mpcmdrun.exe", "mpdefendercoreservice.exe", "securityhealthservice.exe",
        "securityhealthsystray.exe", "securityhealthhost.exe", "mssense.exe", "sensecncproxy.exe", "mpdlpservice.exe",
    };

    public static bool IsDefenderPath(string? path)
    {
        var normal = WinPath.Normalize(path);
        if (normal.Length == 0)
            return false;
        return Folders.Any(folder => normal.Contains(folder, StringComparison.Ordinal));
    }

    /// <summary>A Defender or Windows Security program by its folder, or by name when it sits in a Defender folder.</summary>
    public static bool IsDefenderProgram(string? path)
    {
        if (!IsDefenderPath(path))
            return false;
        var name = WinPath.FileName(path);
        return Names.Contains(name) || WinPath.Normalize(path).Contains(@"\windows defender", StringComparison.Ordinal);
    }

    /// <summary>The Platform folder with the highest version, from names such as "4.18.26100.4-0".</summary>
    public static string? LatestPlatformFolder(IEnumerable<string> folderNames)
    {
        string? best = null;
        Version? bestVersion = null;
        foreach (var name in folderNames)
        {
            var text = name.Split('-')[0];
            if (!Version.TryParse(text, out var version))
                continue;
            if (bestVersion is null || version > bestVersion)
            {
                best = name;
                bestVersion = version;
            }
        }

        return best;
    }
}

/// <summary>Turns what Defender's restore tool said into words a person can use.</summary>
public static class DefenderRestoreOutcome
{
    public static string Explain(int exitCode, string? output, bool fileIsBack, string? path)
    {
        var text = output ?? "";
        var name = string.IsNullOrWhiteSpace(path) ? "the file" : QuarantineView.NameOf(path);
        if (exitCode == 0 && fileIsBack)
            return "Defender restored " + name + ".";
        if (exitCode == 0)
            return "Defender restored " + name + " and then removed it again right away, because its real-time protection still sees it as a threat. "
                + "Serve and Protect will not add a Defender exclusion to keep it. It stays quarantined or removed.";
        if (text.Contains("0x80070005", StringComparison.OrdinalIgnoreCase) || text.Contains("access is denied", StringComparison.OrdinalIgnoreCase)
            || text.Contains("administrator privilege", StringComparison.OrdinalIgnoreCase))
            return "Windows would not let Defender restore " + name + " (access denied). The restore has to run with administrator rights, and this one did not.";
        if (text.Contains("0x80508023", StringComparison.OrdinalIgnoreCase) || text.Contains("not found", StringComparison.OrdinalIgnoreCase)
            || text.Contains("no quarantine", StringComparison.OrdinalIgnoreCase) || text.Contains("0x80070002", StringComparison.OrdinalIgnoreCase))
            return "Defender no longer has " + name + " in its quarantine. It was probably already restored, or Defender deleted it after its retention period.";
        if (text.Contains("0x80070003", StringComparison.OrdinalIgnoreCase) || text.Contains("path not found", StringComparison.OrdinalIgnoreCase))
            return "The folder " + QuarantineView.WhereText(path is null ? null : path[..Math.Max(0, path.LastIndexOf('\\'))]) + " does not exist any more, so Defender had nowhere to put " + name + " back.";
        var detail = text.Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal).Trim();
        if (detail.Length > 160)
            detail = detail[..160] + "…";
        return "Defender could not restore " + name + " (code " + exitCode + ")." + (detail.Length > 0 ? " It said: " + detail : "");
    }
}

/// <summary>Which buttons a notice in the corner of the screen gets. A notice never has to be a plain text balloon.</summary>
public enum ToastAction
{
    OpenQuarantine,
    CheckForUpdates,
    CreateRestorePoint,
    Dismiss,
}

public static class ToastPolicy
{
    private static readonly string[] Danger =
    {
        "malware", "trojan", "threat", "ransom", "encrypt", "blocked", "banned", "stopped", "tamper", "paste-and-run", "hijack", "quarantin", "removed",
    };

    public static bool IsDanger(string title) =>
        Danger.Any(word => title.Contains(word, StringComparison.OrdinalIgnoreCase));

    /// <summary>The buttons for a notice, in order. Anything about a finding offers "Open Quarantine"; every notice can be dismissed.</summary>
    public static List<ToastAction> ButtonsFor(string title)
    {
        var actions = new List<ToastAction>();
        if (title.Contains("update", StringComparison.OrdinalIgnoreCase))
            actions.Add(ToastAction.CheckForUpdates);
        else if (BackupReminder.IsNotice(title))
            actions.Add(ToastAction.CreateRestorePoint);
        else if (IsDanger(title) || title.StartsWith("AI ", StringComparison.OrdinalIgnoreCase) || title.Contains("found", StringComparison.OrdinalIgnoreCase)
            || title.Contains("detected", StringComparison.OrdinalIgnoreCase) || title.Contains("trust", StringComparison.OrdinalIgnoreCase))
            actions.Add(ToastAction.OpenQuarantine);
        actions.Add(ToastAction.Dismiss);
        return actions;
    }

    public static string ButtonText(ToastAction action) => action switch
    {
        ToastAction.OpenQuarantine => "Open Quarantine",
        ToastAction.CheckForUpdates => "Check for updates",
        ToastAction.CreateRestorePoint => RestorePointCreation.ButtonText,
        _ => "Dismiss",
    };
}

/// <summary>The rules that decide what a row may do. Kept here so they are tested on any machine.</summary>
public static class QuarantineRules
{
    /// <summary>The buttons a row offers.</summary>
    public static List<string> Offered(QuarantineSource source, string status)
    {
        var actions = new List<string>();
        switch (source)
        {
            case QuarantineSource.WaitingInstall:
                if (status == QuarantineStatus.Waiting)
                {
                    actions.Add(QuarantineActions.UndoInstall);
                    actions.Add(QuarantineActions.KeepInstall);
                }

                break;
            case QuarantineSource.Banned:
                break;
            case QuarantineSource.ScheduledTask:
            case QuarantineSource.HeldChange:
                if (status is QuarantineStatus.Quarantined or QuarantineStatus.Blocked or QuarantineStatus.TimedOut or QuarantineStatus.Unanswered or QuarantineStatus.Waiting)
                {
                    actions.Add(QuarantineActions.Allow);
                    actions.Add(QuarantineActions.AllowOnce);
                    if (status is QuarantineStatus.TimedOut or QuarantineStatus.Unanswered or QuarantineStatus.Waiting)
                        actions.Add(QuarantineActions.KeepBlocked);
                }

                break;
            case QuarantineSource.DefenderThreat:
                if (status == QuarantineStatus.DefenderQuarantined)
                {
                    actions.Add(QuarantineActions.Allow);
                    actions.Add(QuarantineActions.AllowOnce);
                    actions.Add(QuarantineActions.Ban);
                }

                break;
            default:
                if (status is QuarantineStatus.Quarantined or QuarantineStatus.Blocked or QuarantineStatus.TimedOut or QuarantineStatus.Unanswered or QuarantineStatus.Waiting)
                {
                    actions.Add(QuarantineActions.Allow);
                    actions.Add(QuarantineActions.AllowOnce);
                    actions.Add(QuarantineActions.Ban);
                    if (status is QuarantineStatus.TimedOut or QuarantineStatus.Unanswered or QuarantineStatus.Waiting)
                        actions.Add(QuarantineActions.KeepBlocked);
                }
                else if (status == QuarantineStatus.AllowedOnce)
                {
                    actions.Add(QuarantineActions.Allow);
                    actions.Add(QuarantineActions.Ban);
                }

                break;
        }

        return actions;
    }

    /// <summary>Only "Allow" is remembered, and never for a Defender item: Defender keeps its own say.</summary>
    public static bool AddsToTrust(QuarantineSource source, string action) =>
        action == QuarantineActions.Allow && source is not (QuarantineSource.DefenderThreat or QuarantineSource.WaitingInstall or QuarantineSource.Banned or QuarantineSource.ScheduledTask or QuarantineSource.HeldChange);

    /// <summary>A one-time allow changes nothing that is saved: no trust, no exclusion, no "known good" memory.</summary>
    public static bool RemembersDecision(string action) => action is QuarantineActions.Allow or QuarantineActions.Ban;

    /// <summary>Letting a Defender item through needs a warning the person confirmed by name.</summary>
    public static bool NeedsDefenderWarning(QuarantineSource source, string action) =>
        source == QuarantineSource.DefenderThreat && action is QuarantineActions.Allow or QuarantineActions.AllowOnce;

    /// <summary>The service refuses a Defender restore unless the request names this item's threat.</summary>
    public static bool IsConfirmed(QuarantineEntry entry, IEnumerable<string>? confirmedThreats) =>
        !string.IsNullOrWhiteSpace(entry.ThreatName)
        && confirmedThreats?.Any(name => name.Equals(entry.ThreatName, StringComparison.OrdinalIgnoreCase)) == true;

    public static string DefenderWarning(QuarantineEntry entry) =>
        "Windows Defender found " + (entry.ThreatName ?? "a threat") + " in " + entry.Path + ".\r\n\r\n"
        + "Restoring it puts the file back on your PC through Defender's own restore. If it is what Defender says it is, it can steal or damage your data. "
        + "Serve and Protect adds no Defender exclusion, so Defender may remove it again.\r\n\r\nOnly continue if you are sure this file is safe.";

    /// <summary>MpCmdRun arguments for Defender's own restore. Never "-All": one file at a time.</summary>
    public static List<string> DefenderRestoreArguments(string? path, string? threatName)
    {
        var args = new List<string> { "-Restore" };
        if (!string.IsNullOrWhiteSpace(path))
        {
            args.Add("-FilePath");
            args.Add(path);
        }
        else if (!string.IsNullOrWhiteSpace(threatName))
        {
            args.Add("-Name");
            args.Add(threatName);
        }
        else
        {
            throw new ArgumentException("Defender needs a path or a threat name to restore.");
        }

        return args;
    }

    /// <summary>Never delete Windows itself, Serve and Protect itself, or a drive root.</summary>
    public static bool SafeToDelete(string? path, string? windowsFolder, string? ownFolder)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;
        var normal = WinPath.Normalize(path.Trim().Trim('"'));
        var drivePath = normal.Length > 3 && char.IsLetter(normal[0]) && normal[1] == ':' && (normal[2] == '\\' || normal[2] == '/');
        var sharePath = normal.StartsWith(@"\\", StringComparison.Ordinal) && normal.Length > 4;
        if (!drivePath && !sharePath)
            return false;
        if (!string.IsNullOrWhiteSpace(windowsFolder) && WinPath.IsUnder(normal, windowsFolder))
            return false;
        if (!string.IsNullOrWhiteSpace(ownFolder) && WinPath.IsUnder(normal, ownFolder))
            return false;
        return true;
    }

    /// <summary>The program a startup command runs: the quoted first part, or up to the first ".exe".</summary>
    public static string? ExecutableOf(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
            return null;
        var text = command.Trim();
        if (text[0] == '"')
        {
            var end = text.IndexOf('"', 1);
            return end > 1 ? text[1..end] : null;
        }

        var exe = text.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exe > 0)
            return text[..(exe + 4)];
        var space = text.IndexOf(' ');
        return space > 0 ? text[..space] : text;
    }

    /// <summary>The path of a "file:_C:\x" Defender resource, or null for web and container resources.</summary>
    public static string? FileOfResource(string? resource)
    {
        if (string.IsNullOrWhiteSpace(resource))
            return null;
        const string prefix = "file:_";
        if (!resource.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            return null;
        var path = resource[prefix.Length..];
        var arrow = path.IndexOf("->", StringComparison.Ordinal);
        if (arrow >= 0)
            path = path[..arrow];
        return path.Length == 0 ? null : path;
    }
}

/// <summary>One detection Windows Defender reported, from Get-MpThreatDetection joined to Get-MpThreat.</summary>
public sealed record DefenderDetection(string DetectionId, long ThreatId, string ThreatName, DateTimeOffset Time, int ActionId, bool ActionSucceeded, string? Process, string? Path);

public static class DefenderDetections
{
    /// <summary>The PowerShell that prints detections and threats as JSON. Single-quoted so the shell does not expand it.</summary>
    public const string ReadScript =
        "$threats = @(Get-MpThreat | ForEach-Object { [pscustomobject]@{ ThreatID = [string]$_.ThreatID; ThreatName = $_.ThreatName } }); "
        + "$found = @(Get-MpThreatDetection | ForEach-Object { [pscustomobject]@{ DetectionID = [string]$_.DetectionID; ThreatID = [string]$_.ThreatID; "
        + "Time = $_.InitialDetectionTime.ToUniversalTime().ToString('o'); ActionID = [int]$_.CleaningActionID; Success = [bool]$_.ActionSuccess; "
        + "Process = [string]$_.ProcessName; Resources = @($_.Resources | ForEach-Object { [string]$_ }) } }); "
        + "ConvertTo-Json -Compress -InputObject ([pscustomobject]@{ Threats = $threats; Detections = $found })";

    public static List<DefenderDetection> Parse(string? json)
    {
        var list = new List<DefenderDetection>();
        if (string.IsNullOrWhiteSpace(json))
            return list;
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            var names = new Dictionary<string, string>();
            foreach (var threat in Items(root, "Threats"))
                names[Text(threat, "ThreatID")] = Text(threat, "ThreatName");
            foreach (var found in Items(root, "Detections"))
            {
                var id = Text(found, "ThreatID");
                var path = found.TryGetProperty("Resources", out var resources) && resources.ValueKind == JsonValueKind.Array
                    ? resources.EnumerateArray().Select(item => QuarantineRules.FileOfResource(item.GetString())).FirstOrDefault(item => item is not null)
                    : resources.ValueKind == JsonValueKind.String ? QuarantineRules.FileOfResource(resources.GetString()) : null;
                _ = long.TryParse(id, out var threatId);
                _ = DateTimeOffset.TryParse(Text(found, "Time"), out var time);
                _ = int.TryParse(Text(found, "ActionID"), out var action);
                list.Add(new DefenderDetection(
                    Text(found, "DetectionID"),
                    threatId,
                    names.TryGetValue(id, out var name) && name.Length > 0 ? name : "Threat " + id,
                    time.ToLocalTime(),
                    action,
                    found.TryGetProperty("ActionSuccess", out var success) ? success.ValueKind == JsonValueKind.True : found.TryGetProperty("Success", out var ok) && ok.ValueKind == JsonValueKind.True,
                    NullIfBlank(Text(found, "Process")) is { } process && !process.Equals("Unknown", StringComparison.OrdinalIgnoreCase) ? process : null,
                    path));
            }
        }
        catch (JsonException)
        {
            return new List<DefenderDetection>();
        }

        return list.OrderByDescending(item => item.Time).ToList();
    }

    /// <summary>One row per threat and file: Defender logs a detection every time it looks, and the newest one says what happened last.</summary>
    public static List<DefenderDetection> Latest(IEnumerable<DefenderDetection> detections) =>
        detections
            .GroupBy(item => item.ThreatId + "|" + (item.Path is null ? item.DetectionId : item.Path.ToUpperInvariant()))
            .Select(group => group.OrderByDescending(item => item.Time).First())
            .OrderByDescending(item => item.Time)
            .ToList();

    /// <summary>Like <see cref="Latest"/>, with how many times each file was detected.</summary>
    public static List<(DefenderDetection Latest, int Count)> Collapse(IEnumerable<DefenderDetection> detections) =>
        detections
            .GroupBy(item => item.ThreatId + "|" + (item.Path is null ? item.DetectionId : item.Path.ToUpperInvariant()))
            .Select(group => (group.OrderByDescending(item => item.Time).First(), group.Count()))
            .OrderByDescending(item => item.Item1.Time)
            .ToList();

    /// <summary>Defender's CleaningActionID as a status. 2 is quarantine; 3 is remove.</summary>
    public static string StatusOf(DefenderDetection detection) => detection.ActionId switch
    {
        2 when detection.ActionSucceeded => QuarantineStatus.DefenderQuarantined,
        3 when detection.ActionSucceeded => QuarantineStatus.DefenderRemoved,
        _ => QuarantineStatus.DefenderOther,
    };

    private static IEnumerable<JsonElement> Items(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var value))
            yield break;
        if (value.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in value.EnumerateArray())
                yield return item;
        }
        else if (value.ValueKind == JsonValueKind.Object)
        {
            yield return value;
        }
    }

    private static string Text(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) ? value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : value.ToString() : "";

    private static string? NullIfBlank(string text) => string.IsNullOrWhiteSpace(text) ? null : text;
}

/// <summary>A file or Defender threat the user banned. Saved in config.json, which the service owns.</summary>
public sealed class BannedRecord
{
    public string Sha256 { get; set; } = "";
    public string Path { get; set; } = "";
    public string? ThreatName { get; set; }

    /// <summary>The Defender detection or Serve and Protect record this ban came from.</summary>
    public string? SourceId { get; set; }

    public DateTimeOffset BannedAt { get; set; }
}

public static class BanList
{
    /// <summary>Banned by the file's hash. A file with a banned name but another hash is not banned.</summary>
    public static bool IsBanned(IEnumerable<BannedRecord> banned, string? sha256) =>
        !string.IsNullOrWhiteSpace(sha256)
        && banned.Any(item => item.Sha256.Length > 0 && item.Sha256.Equals(sha256.Trim(), StringComparison.OrdinalIgnoreCase));

    public static bool IsSourceBanned(IEnumerable<BannedRecord> banned, string? sourceId) =>
        !string.IsNullOrWhiteSpace(sourceId) && banned.Any(item => string.Equals(item.SourceId, sourceId, StringComparison.OrdinalIgnoreCase));

    public static void Add(List<BannedRecord> banned, BannedRecord record)
    {
        if (record.Sha256.Length > 0)
            banned.RemoveAll(item => item.Sha256.Equals(record.Sha256, StringComparison.OrdinalIgnoreCase));
        else if (!string.IsNullOrWhiteSpace(record.SourceId))
            banned.RemoveAll(item => string.Equals(item.SourceId, record.SourceId, StringComparison.OrdinalIgnoreCase));
        banned.Add(record);
    }
}

/// <summary>An "Undo this install?" question that is still waiting for an answer. It survives closing the window and restarts.</summary>
public sealed class PendingUndoOffer
{
    public string JournalId { get; set; } = "";
    public string Title { get; set; } = "";
    public List<string> Findings { get; set; } = new();
    public DateTimeOffset FirstAt { get; set; }
    public DateTimeOffset LastAt { get; set; }

    /// <summary>Null while waiting; otherwise "kept" or "undone".</summary>
    public string? Answer { get; set; }

    public DateTimeOffset? AnsweredAt { get; set; }

    public bool Waiting => Answer is null;
}

public static class UndoOffers
{
    private const int MaxKept = 50;

    /// <summary>Adds a finding. A second finding in the same install joins the same question. Returns true for a new question.</summary>
    public static bool Raise(List<PendingUndoOffer> offers, string journalId, string title, DateTimeOffset now, string? details = null)
    {
        var finding = string.IsNullOrWhiteSpace(details) ? title : title + "\r\n" + details.Trim();
        var existing = offers.FirstOrDefault(item => item.Waiting && item.JournalId.Equals(journalId, StringComparison.OrdinalIgnoreCase));
        if (existing is not null)
        {
            existing.LastAt = now;
            if (!existing.Findings.Contains(finding, StringComparer.OrdinalIgnoreCase))
                existing.Findings.Add(finding);
            return false;
        }

        offers.Add(new PendingUndoOffer { JournalId = journalId, Title = title, Findings = new List<string> { finding }, FirstAt = now, LastAt = now });
        var surplus = offers.Count - MaxKept;
        if (surplus > 0)
        {
            foreach (var old in offers.Where(item => !item.Waiting).OrderBy(item => item.AnsweredAt).Take(surplus).ToList())
                offers.Remove(old);
        }

        return true;
    }

    /// <summary>Records the answer ("kept" or "undone"). Closing a window is not an answer and never calls this.</summary>
    public static bool Answer(List<PendingUndoOffer> offers, string journalId, string answer, DateTimeOffset now)
    {
        var found = false;
        foreach (var item in offers.Where(item => item.Waiting && item.JournalId.Equals(journalId, StringComparison.OrdinalIgnoreCase)))
        {
            item.Answer = answer;
            item.AnsweredAt = now;
            found = true;
        }

        return found;
    }

    public static List<PendingUndoOffer> Waiting(IEnumerable<PendingUndoOffer> offers) =>
        offers.Where(item => item.Waiting).OrderByDescending(item => item.LastAt).ToList();
}

/// <summary>What a corner notice says and which notices are the same one, so repeats update one notice instead of stacking.</summary>
public static class ToastNotice
{
    /// <summary>A notice closes by itself after this long, unless the mouse is over it.</summary>
    public const int LifetimeMs = 10000;

    public sealed record Parsed(string Key, string Title, string Line, bool IsDefender);

    /// <summary>Reads "Threat:" and "Path:" out of a Defender notice body.</summary>
    public static (string? Threat, string? Path) DefenderFields(string body)
    {
        string? threat = null;
        string? path = null;
        foreach (var raw in body.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("Threat:", StringComparison.OrdinalIgnoreCase))
                threat = line["Threat:".Length..].Trim();
            else if (line.StartsWith("Path:", StringComparison.OrdinalIgnoreCase))
                path = QuarantineRules.FileOfResource(line["Path:".Length..].Trim())?.Replace(@"\\", @"\", StringComparison.Ordinal);
        }

        return (threat, path);
    }

    public static bool IsDefenderTitle(string title) => title.StartsWith("Defender ", StringComparison.OrdinalIgnoreCase)
        && (title.Contains("malware", StringComparison.OrdinalIgnoreCase) || title.Contains("threat", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The key, heading and one-line text of a notice. Every Defender event about the same threat in the same file
    /// (found, found again, blocked or removed) has the same key, so it is one notice.
    /// </summary>
    public static Parsed Parse(string title, string body)
    {
        var flat = string.Join(" ", body.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n').Select(line => line.Trim()).Where(line => line.Length > 0));
        if (IsDefenderTitle(title))
        {
            var (threat, path) = DefenderFields(body);
            if (!string.IsNullOrWhiteSpace(threat) || !string.IsNullOrWhiteSpace(path))
            {
                var file = string.IsNullOrWhiteSpace(path) ? "" : QuarantineView.NameOf(path);
                var line = string.IsNullOrWhiteSpace(threat) ? file : string.IsNullOrWhiteSpace(file) ? threat! : threat + " in " + file;
                var key = "defender|" + (threat ?? "").ToLowerInvariant() + "|" + (path ?? "").ToLowerInvariant();
                return new Parsed(key, title, line, true);
            }
        }

        if (flat.Length > 140)
            flat = flat[..137] + "…";
        return new Parsed("notice|" + title.ToLowerInvariant() + "|" + flat.ToLowerInvariant(), title, flat, false);
    }

    /// <summary>The heading with the repeat count: "Defender found malware (3)".</summary>
    public static string Heading(string title, int count) => count > 1 ? title + " (" + count + ")" : title;
}

/// <summary>
/// The size and place of everything in a corner notice, in device pixels for one DPI. The window is sized from this,
/// so the heading, the one-line text and the buttons are inside it at every scale.
/// </summary>
public static class ToastLayout
{
    public sealed record Result(int Width, int Height, (int X, int Y, int W, int H) Title, (int X, int Y, int W, int H) Body, List<(int X, int Y, int W, int H)> Buttons);

    public static int Scale(int pixels, int dpi) => (int)Math.Round(pixels * Math.Max(dpi, 48) / 96.0);

    /// <param name="dpi">The window's DPI (96 = 100%, 144 = 150%, 192 = 200%, 240 = 250%).</param>
    /// <param name="title">Measured heading size.</param>
    /// <param name="body">Measured text size; (0, 0) when there is no text.</param>
    /// <param name="buttons">Measured button sizes, in order.</param>
    public static Result Compute(int dpi, (int W, int H) title, (int W, int H) body, IReadOnlyList<(int W, int H)> buttons)
    {
        int S(int px) => Scale(px, dpi);
        var border = S(3);
        var padX = S(14);
        var padY = S(10);
        var gap = S(6);
        var buttonGap = S(8);
        var minWidth = S(360);
        var maxWidth = S(560);

        var buttonsWidth = buttons.Sum(b => b.W) + Math.Max(0, buttons.Count - 1) * buttonGap;
        var content = Math.Max(Math.Max(title.W, body.W), buttonsWidth);
        var width = Math.Clamp(content + 2 * (padX + border), minWidth, Math.Max(maxWidth, buttonsWidth + 2 * (padX + border)));
        var inner = width - 2 * (padX + border);

        var y = border + padY;
        var titleBox = (padX + border, y, inner, title.H);
        y += title.H;
        var bodyBox = (padX + border, y, inner, 0);
        if (body.H > 0)
        {
            y += gap / 2;
            bodyBox = (padX + border, y, inner, body.H);
            y += body.H;
        }

        var placed = new List<(int X, int Y, int W, int H)>();
        if (buttons.Count > 0)
        {
            y += gap + S(2);
            var x = padX + border;
            var rowHeight = buttons.Max(b => b.H);
            foreach (var button in buttons)
            {
                placed.Add((x, y + (rowHeight - button.H) / 2, button.W, button.H));
                x += button.W + buttonGap;
            }

            y += rowHeight;
        }

        var height = y + padY + border;
        return new Result(width, height, titleBox, bodyBox, placed);
    }

    /// <summary>True when every part is inside the window.</summary>
    public static bool AllInside(Result layout)
    {
        bool Inside((int X, int Y, int W, int H) box) => box.X >= 0 && box.Y >= 0 && box.X + box.W <= layout.Width && box.Y + box.H <= layout.Height;
        return Inside(layout.Title) && (layout.Body.H == 0 || Inside(layout.Body)) && layout.Buttons.All(Inside);
    }
}
