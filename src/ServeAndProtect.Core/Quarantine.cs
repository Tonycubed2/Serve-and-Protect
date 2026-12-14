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
}

/// <summary>The words the Quarantine window and the service use for what happened to an item.</summary>
public static class QuarantineStatus
{
    public const string Quarantined = "Quarantined";
    public const string Blocked = "Blocked";
    public const string Waiting = "Waiting for your answer";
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

    public static bool IsKnown(string? action) =>
        action is Allow or AllowOnce or Ban or UndoInstall or KeepInstall;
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
            case QuarantineSource.DefenderThreat:
                if (status == QuarantineStatus.DefenderQuarantined)
                {
                    actions.Add(QuarantineActions.Allow);
                    actions.Add(QuarantineActions.AllowOnce);
                    actions.Add(QuarantineActions.Ban);
                }

                break;
            default:
                if (status is QuarantineStatus.Quarantined or QuarantineStatus.Blocked)
                {
                    actions.Add(QuarantineActions.Allow);
                    actions.Add(QuarantineActions.AllowOnce);
                    actions.Add(QuarantineActions.Ban);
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
        action == QuarantineActions.Allow && source is not (QuarantineSource.DefenderThreat or QuarantineSource.WaitingInstall or QuarantineSource.Banned);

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
