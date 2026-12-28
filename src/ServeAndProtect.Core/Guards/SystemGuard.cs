namespace ServeAndProtect.Core;

/// <summary>
/// The system-setting guards added after the scheduled-task guard. Every guard follows the same
/// rule: what existed before the first run is only reported, something new is neutralized where
/// that is safe, and the user is asked.
/// </summary>
public enum GuardKind
{
    StartupEntries,
    Services,
    LocalAccounts,
    DefenderExclusions,
    DefenderSettings,
    RootCertificates,
    Recovery,
    BrowserExtensions,
    DebuggerHijack,
    PasteAndRun,
    Backups,
    ScheduledTasks,
    BlockedPrograms,
}

/// <summary>One thing a guard watches. <see cref="Fingerprint"/> changes when the thing changes.</summary>
public sealed record GuardItem(GuardKind Kind, string Key, string Name, string Detail, string Fingerprint)
{
    public string? Note { get; init; }
}

public enum GuardChangeType
{
    Added,
    Changed,
    Removed,
}

public sealed record GuardChange(GuardItem Item, GuardChangeType Type, string? PreviousFingerprint);

public enum GuardDecision
{
    /// <summary>Accept silently, but log it.</summary>
    Allow,
    /// <summary>Neutralize where safe, alert, and ask.</summary>
    NeutralizeAndAsk,
    /// <summary>Alert and list only. Nothing is changed.</summary>
    AlertOnly,
}

public static class GuardText
{
    public static string Title(GuardKind kind) => kind switch
    {
        GuardKind.StartupEntries => "Startup entries",
        GuardKind.Services => "Windows services",
        GuardKind.LocalAccounts => "Local accounts and administrators",
        GuardKind.DefenderExclusions => "Defender exclusions",
        GuardKind.DefenderSettings => "Defender settings",
        GuardKind.RootCertificates => "Root certificates",
        GuardKind.Recovery => "Recovery tampering",
        GuardKind.BrowserExtensions => "Browser extensions",
        GuardKind.DebuggerHijack => "Debugger hijacks (Image File Execution Options)",
        GuardKind.PasteAndRun => "Paste-and-run commands",
        GuardKind.Backups => "Backups",
        _ => kind.ToString(),
    };

    public static string WhatHappens(GuardKind kind) => kind switch
    {
        GuardKind.StartupEntries => "A new Run, RunOnce or Startup-folder entry is moved to a quarantine that can be restored, then you are asked.",
        GuardKind.Services => "A new service, or a service whose program or start type changed, is set to Disabled and stopped, then you are asked.",
        GuardKind.LocalAccounts => "A new local account is disabled, and a new administrator is taken out of the Administrators group, then you are asked.",
        GuardKind.DefenderExclusions => "A new Defender exclusion that Serve and Protect did not add is removed, then you are asked.",
        GuardKind.DefenderSettings => "A Defender setting that was weakened by something other than Serve and Protect is put back, then you are asked whether it was you.",
        GuardKind.RootCertificates => "A new root certificate is copied to quarantine and removed from the store, then you are asked.",
        GuardKind.Recovery => "Commands that turn off Windows recovery or delete shadow copies, backup catalogs or the change journal are stopped, and the setting is turned back on. No exceptions, even while a checked program is running.",
        GuardKind.BrowserExtensions => "New Chrome, Edge and Firefox extensions are reported and listed. Nothing is removed.",
        GuardKind.DebuggerHijack => "A new Debugger, GlobalFlag or SilentProcessExit value is removed, then you are asked.",
        GuardKind.PasteAndRun => "A script program started from the Run box or Explorer with a hidden download or encoded command is stopped and the command is shown.",
        GuardKind.Backups => "A weekly reminder to back up, plus restore point and File History status.",
        _ => "",
    };

    public const string BaselineOnly =
        "These were already on this PC before Serve and Protect first ran. They were not removed. Look them up before you change anything.";
}

/// <summary>Baseline-versus-current comparison shared by every guard.</summary>
public static class GuardDiff
{
    public static IReadOnlyList<GuardChange> Diff(
        IReadOnlyDictionary<string, string> known,
        IEnumerable<GuardItem> current,
        bool includeRemoved = false)
    {
        var changes = new List<GuardChange>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in current)
        {
            if (!seen.Add(item.Key))
                continue;
            if (!known.TryGetValue(item.Key, out var prior))
            {
                changes.Add(new GuardChange(item, GuardChangeType.Added, null));
                continue;
            }

            if (!string.Equals(prior, item.Fingerprint, StringComparison.OrdinalIgnoreCase))
                changes.Add(new GuardChange(item, GuardChangeType.Changed, prior));
        }

        if (includeRemoved)
        {
            foreach (var (key, fingerprint) in known)
            {
                if (!seen.Contains(key))
                    changes.Add(new GuardChange(new GuardItem(default, key, key, "", fingerprint), GuardChangeType.Removed, fingerprint));
            }
        }

        return changes;
    }

    public static Dictionary<string, string> Snapshot(IEnumerable<GuardItem> items)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in items)
            map[item.Key] = item.Fingerprint;
        return map;
    }
}

/// <summary>
/// Saved state for every guard: the first-run baseline, what is currently accepted, and what the
/// user trusts. Stored as JSON in ProgramData.
/// </summary>
public sealed class GuardEventRecord
{
    public DateTimeOffset Time { get; set; }
    public GuardKind Kind { get; set; }
    public string Title { get; set; } = "";
    public string Detail { get; set; } = "";
}

public sealed class GuardStateDocument
{
    public const int MaxEvents = 300;

    public Dictionary<string, Dictionary<string, string>> Baseline { get; set; } = new();
    public List<GuardEventRecord> Events { get; set; } = new();
    public DateTimeOffset? LastBackupReminder { get; set; }

    public void AddEvent(GuardKind kind, string title, string detail, DateTimeOffset time)
    {
        Events.Add(new GuardEventRecord { Time = time, Kind = kind, Title = title, Detail = detail });
        if (Events.Count > MaxEvents)
            Events.RemoveRange(0, Events.Count - MaxEvents);
    }

    public Dictionary<string, Dictionary<string, string>> Known { get; set; } = new();
    public Dictionary<string, List<string>> Trusted { get; set; } = new();

    public bool HasBaseline(GuardKind kind) => Baseline.ContainsKey(kind.ToString());

    public Dictionary<string, string> KnownFor(GuardKind kind)
    {
        if (!Known.TryGetValue(kind.ToString(), out var map))
        {
            map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Known[kind.ToString()] = map;
        }
        else if (!ReferenceEquals(map.Comparer, StringComparer.OrdinalIgnoreCase))
        {
            map = new Dictionary<string, string>(map, StringComparer.OrdinalIgnoreCase);
            Known[kind.ToString()] = map;
        }

        return map;
    }

    public Dictionary<string, string> BaselineFor(GuardKind kind) =>
        Baseline.TryGetValue(kind.ToString(), out var map)
            ? new Dictionary<string, string>(map, StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    public void SetBaseline(GuardKind kind, IEnumerable<GuardItem> items)
    {
        var snapshot = GuardDiff.Snapshot(items);
        Baseline[kind.ToString()] = snapshot;
        Known[kind.ToString()] = new Dictionary<string, string>(snapshot, StringComparer.OrdinalIgnoreCase);
    }

    public void Accept(GuardItem item) => KnownFor(item.Kind)[item.Key] = item.Fingerprint;

    public void Forget(GuardKind kind, string key) => KnownFor(kind).Remove(key);

    public bool IsBaseline(GuardKind kind, string key) => BaselineFor(kind).ContainsKey(key);

    public bool IsTrusted(GuardKind kind, string key) =>
        Trusted.TryGetValue(kind.ToString(), out var list) && list.Contains(key, StringComparer.OrdinalIgnoreCase);

    public void Trust(GuardItem item)
    {
        if (!Trusted.TryGetValue(item.Kind.ToString(), out var list))
        {
            list = new List<string>();
            Trusted[item.Kind.ToString()] = list;
        }

        if (!list.Contains(item.Key, StringComparer.OrdinalIgnoreCase))
            list.Add(item.Key);
        Accept(item);
    }

    /// <summary>
    /// Rebuilds the accepted list after a change made in a Serve and Protect window. Those are always allowed.
    /// </summary>
    public void AcceptAll(GuardKind kind, IEnumerable<GuardItem> items) =>
        Known[kind.ToString()] = GuardDiff.Snapshot(items);
}
