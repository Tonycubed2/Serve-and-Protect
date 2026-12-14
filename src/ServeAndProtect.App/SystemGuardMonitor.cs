using System.Text.Json;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed record CreatorInfo(string Path, string? Publisher, bool Trusted, bool WindowsComponent);

/// <summary>What the system guards need from the rest of the app.</summary>
internal interface IGuardHost
{
    SelfChangeLedger SelfChanges { get; }
    AlertRateLimit RateLimit { get; }
    PromptChoice Ask(PromptRequest request);
    bool AskYesNo(string title, string details);
    void Balloon(string title, string body);
    void Report(string title, string body);
    void Email(string subject, string body);
    CreatorInfo? RecentCreator();
    bool RealtimePausedByUs { get; }
    IReadOnlyList<string> OwnExclusions { get; }
}

internal sealed record Neutralized(string What, GuardItem? After, QuarantineRecord? Record);

/// <summary>
/// Runs the system guards at startup and about every 20 seconds. User mode only: a change is seen a
/// few seconds after Windows made it, then undone or reported.
/// </summary>
internal sealed class SystemGuardMonitor : IDisposable, IGuardMonitor
{
    private static readonly TimeSpan ScanInterval = TimeSpan.FromSeconds(20);
    private static readonly TimeSpan RecoveryInterval = TimeSpan.FromMinutes(5);

    private readonly IGuardHost _host;
    private readonly object _sync = new();
    private readonly HashSet<string> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<GuardKind> _ownChange = new();
    private GuardStateDocument _state = new();
    private System.Threading.Timer? _timer;
    private int _busy;
    private bool _disposed;
    private DateTimeOffset _nextRecovery = DateTimeOffset.MinValue;
    private DateTimeOffset _nextBackupCheck = DateTimeOffset.MinValue;
    private string? _currentUserSid;

    public SystemGuardMonitor(IGuardHost host)
    {
        _host = host;
    }

    /// <summary>Told before a Run value is put back, so the one-second registry watcher accepts it.</summary>
    public Action<string>? RunValueRestored { get; set; }

    public void Start()
    {
        _state = LoadState();
        _state.LastBackupReminder ??= DateTimeOffset.Now;
        SaveState();
        _timer = new System.Threading.Timer(_ => Scan(), null, TimeSpan.FromSeconds(3), ScanInterval);
    }

    public void Dispose()
    {
        _disposed = true;
        _timer?.Dispose();
    }

    public void RequestRecoveryCheck()
    {
        _nextRecovery = DateTimeOffset.MinValue;
        _ = Task.Run(Scan);
    }

    public void RecordEvent(GuardKind kind, string title, string detail)
    {
        lock (_sync)
        {
            _state.AddEvent(kind, title, detail, DateTimeOffset.Now);
            SaveState();
        }

        GuardJournal.Write(kind, title + ". " + detail);
    }

    public IReadOnlyList<GuardEventRecord> Events(GuardKind kind)
    {
        lock (_sync)
            return _state.Events.Where(item => item.Kind == kind).OrderByDescending(item => item.Time).ToList();
    }

    public string StatusOf(GuardItem item)
    {
        lock (_sync)
        {
            if (_pending.Contains(PendingKey(item.Kind, item.Key)))
                return "Waiting for your answer";
            if (item.Kind == GuardKind.StartupEntries && !StartupEntryGuard.IsFolderId(item.Key))
                return "Run key (checked every second)";
            if (_state.IsTrusted(item.Kind, item.Key))
                return "Trusted";
            if (_state.IsBaseline(item.Kind, item.Key))
                return "Before first run";
            return _state.KnownFor(item.Kind).ContainsKey(item.Key) ? "Allowed" : "New";
        }
    }

    /// <summary>
    /// Runs a change made in a Serve and Protect window. Those are always allowed, so the result is
    /// accepted as the new normal.
    /// </summary>
    public void RunOwnChange(GuardKind kind, Action change)
    {
        BeginOwnChange(kind);
        try
        {
            change();
        }
        finally
        {
            EndOwnChange(kind);
        }
    }

    /// <summary>A Serve and Protect window (maybe in the tray process) is about to change this kind of setting.</summary>
    public void BeginOwnChange(GuardKind kind)
    {
        lock (_sync)
            _ownChange.Add(kind);
    }

    /// <summary>The window's change is done: accept the current state as the new normal.</summary>
    public void EndOwnChange(GuardKind kind)
    {
        try
        {
            var current = kind == GuardKind.StartupEntries ? SystemQueries.ReadStartupFolderItems() : Read(kind);
            lock (_sync)
            {
                if (current is not null)
                    _state.AcceptAll(kind, current);
                SaveState();
            }
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }

        lock (_sync)
            _ownChange.Remove(kind);
    }

    /// <summary>Forgets that an item is trusted, so its next change is caught again.</summary>
    public void Untrust(GuardKind kind, string key)
    {
        lock (_sync)
        {
            if (_state.Trusted.TryGetValue(kind.ToString(), out var list))
                list.RemoveAll(item => item.Equals(key, StringComparison.OrdinalIgnoreCase));
            SaveState();
        }
    }

    /// <summary>Puts a quarantined item back because the user asked in a Serve and Protect window.</summary>
    public void RestoreFromWindow(QuarantineRecord record)
    {
        RunOwnChange(record.Kind, () =>
        {
            Undo(record);
            lock (_sync)
            {
                var trusted = _state.Trusted.TryGetValue(record.Kind.ToString(), out var list) ? list : null;
                if (trusted is null)
                {
                    trusted = new List<string>();
                    _state.Trusted[record.Kind.ToString()] = trusted;
                }

                if (!trusted.Contains(record.Key, StringComparer.OrdinalIgnoreCase))
                    trusted.Add(record.Key);
            }
        });
        GuardJournal.Write(record.Kind, "You restored " + record.Name + " from quarantine.");
    }

    /// <summary>
    /// "Allow this one time": puts the item back and accepts it as it is now, but does not add it to the trusted list.
    /// If it changes again, or is removed and comes back, it is caught and asked about again.
    /// </summary>
    public void RestoreOnce(QuarantineRecord record)
    {
        RunOwnChange(record.Kind, () => Undo(record));
        GuardJournal.Write(record.Kind, "You allowed " + record.Name + " this one time. It was not added to the trusted list.");
    }

    /// <summary>The current items for a list window. Returns null when Windows could not be read.</summary>
    public IReadOnlyList<GuardItem>? Read(GuardKind kind) => kind switch
    {
        GuardKind.StartupEntries => SystemQueries.ReadStartupItems(),
        GuardKind.Services => ServiceItems(SystemQueries.ReadServices()),
        GuardKind.LocalAccounts => AccountItems(),
        GuardKind.DefenderExclusions => SystemQueries.ReadExclusions()?.Select(DefenderGuard.ExclusionItem).ToList(),
        GuardKind.DefenderSettings => SystemQueries.ReadDefenderPreferences()?.Select(pair => DefenderGuard.PreferenceItem(pair.Key, pair.Value)).ToList(),
        GuardKind.RootCertificates => SystemQueries.ReadRootCertificates().Select(RootCertificateGuard.ToItem).ToList(),
        GuardKind.BrowserExtensions => SystemQueries.ReadBrowserExtensions().Select(BrowserExtensionGuard.ToItem).ToList(),
        GuardKind.DebuggerHijack => SystemQueries.ReadIfeoItems(),
        GuardKind.PasteAndRun => SystemQueries.ReadRunMru().Select(pair => new GuardItem(GuardKind.PasteAndRun, pair.Key, PasteAndRunGuard.CleanRunMru(pair.Value), "Typed in the Run box", pair.Value)).ToList(),
        GuardKind.Recovery => RecoveryItems(SystemQueries.ReadRecoveryState()),
        _ => Array.Empty<GuardItem>(),
    };

    private void Scan()
    {
        if (_disposed || Interlocked.Exchange(ref _busy, 1) == 1)
            return;
        try
        {
            var userStep = Step(CheckUserHive);
            Step(ScanStartupFolders);
            Step(ScanServices);
            Step(ScanAccounts);
            Step(ScanDefender);
            Step(ScanRootCertificates);
            Step(ScanIfeo);
            Step(ScanBrowserExtensions);
            if (userStep != UserHivePolicy.Step.Skip)
                Step(ScanRunBox);
            Step(ScanRecovery);
            Step(CheckBackupReminder);
        }
        finally
        {
            Interlocked.Exchange(ref _busy, 0);
        }
    }

    private string? _hiveState;

    /// <summary>
    /// At sign-in the user's registry becomes readable and their personal root certificates and Run-box
    /// history appear all at once. Take them as the starting point instead of asking about each one.
    /// </summary>
    private UserHivePolicy.Step CheckUserHive()
    {
        var state = UserScope.HiveState();
        var step = UserHivePolicy.Next(_hiveState, state);
        if (step != UserHivePolicy.Step.Skip)
            _hiveState = state;
        if (step != UserHivePolicy.Step.Rebaseline)
            return step;
        foreach (var kind in new[] { GuardKind.RootCertificates, GuardKind.PasteAndRun })
        {
            var items = Read(kind);
            if (items is null)
                continue;
            lock (_sync)
            {
                if (_state.HasBaseline(kind))
                    _state.AcceptAll(kind, items);
            }
        }

        lock (_sync)
            SaveState();
        Log.Info("The signed-in user's root certificates and Run-box history were read as the starting point.");
        return step;
    }

    private static T? Step<T>(Func<T> action) where T : struct
    {
        try
        {
            return action();
        }
        catch (Exception ex)
        {
            Log.Error(ex);
            return null;
        }
    }

    private static void Step(Action action)
    {
        try
        {
            action();
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }
    }

    // ---------- Guards ----------

    private void ScanStartupFolders()
    {
        // Run and RunOnce values are handled every second by the registry watcher in GuardEngine.
        var current = SystemQueries.ReadStartupFolderItems();
        Handle(GuardKind.StartupEntries, current, "Startup-folder file", (item, _) =>
            {
                if (StartupEntryGuard.IsOwn(item.Key, item.Detail))
                    return GuardDecision.Allow;
                var creator = _host.RecentCreator();
                return creator is { Trusted: true } ? GuardDecision.Allow : GuardDecision.NeutralizeAndAsk;
            },
            item =>
            {
                var record = SystemQueries.QuarantineStartup(item, "New Startup-folder file");
                return record is null ? null : new Neutralized("It was moved to quarantine: " + record.FilePath, null, record);
            },
            item => "A file was added to a Startup folder, so it would run at every sign-in:\r\n" + item.Detail,
            baselineConcern: null);
    }

    private void ScanServices()
    {
        var services = SystemQueries.ReadServices();
        var byName = services.ToDictionaryFirst(service => service.Name, StringComparer.OrdinalIgnoreCase);
        Handle(GuardKind.Services, ServiceItems(services), "Windows service", (item, change) =>
            {
                if (!byName.TryGetValue(item.Key, out var service))
                    return GuardDecision.Allow;
                var binary = ResolveServiceBinary(service.ImagePath);
                var (valid, publisher) = binary.Length > 0 && File.Exists(binary) ? ProcessInspector.ReadSignature(binary) : (false, null);
                var creator = _host.RecentCreator();
                return ServiceGuard.Decide(service, valid && KnownPublishers.IsWellKnown(publisher), creator is { Trusted: true }, valid);
            },
            item =>
            {
                if (!byName.TryGetValue(item.Key, out var service) || !SystemQueries.DisableService(service.Name))
                    return null;
                var record = new QuarantineRecord
                {
                    Kind = GuardKind.Services,
                    Key = item.Key,
                    Name = item.Name,
                    Data = service.ImagePath,
                    Extra = service.Start.ToString(System.Globalization.CultureInfo.InvariantCulture),
                };
                QuarantineStore.Add(record);
                return new Neutralized("It was stopped and set to Disabled.", ServiceGuard.ToItem(service with { Start = 4 }), record);
            },
            item => "A Windows service was added or changed:\r\n" + item.Name + "\r\n" + item.Detail + "\r\n"
                + CommandPatterns.Explain(CommandPatterns.Classify(byName.TryGetValue(item.Key, out var s) ? s.ImagePath : null)),
            baselineConcern: item => byName.TryGetValue(item.Key, out var s) && CommandPatterns.IsUserWritable(ServiceGuard.BinaryPath(s.ImagePath))
                ? "Runs from a user-writable folder: " + s.ImagePath
                : null);
    }

    private void ScanAccounts()
    {
        _currentUserSid ??= SystemQueries.CurrentUserSid();
        var current = AccountItems();
        if (current is null)
            return;
        Handle(GuardKind.LocalAccounts, current, "Local account", (item, _) =>
            {
                var creator = _host.RecentCreator();
                return AccountGuard.Decide(item.Key, _currentUserSid ?? "", creator is { Trusted: true });
            },
            item =>
            {
                var sid = AccountGuard.SidOf(item.Key);
                if (AccountGuard.IsUserKey(item.Key))
                {
                    if (!SystemQueries.SetUserEnabled(sid, false))
                        return null;
                    var record = new QuarantineRecord { Kind = GuardKind.LocalAccounts, Key = item.Key, Name = item.Name, Extra = "user" };
                    QuarantineStore.Add(record);
                    return new Neutralized("The account was disabled. It was not deleted.", item, record);
                }

                if (!SystemQueries.RemoveAdmin(sid))
                    return null;
                var adminRecord = new QuarantineRecord { Kind = GuardKind.LocalAccounts, Key = item.Key, Name = item.Name, Extra = "admin" };
                QuarantineStore.Add(adminRecord);
                return new Neutralized("It was taken out of the Administrators group. The account itself was not changed.", null, adminRecord);
            },
            item => (AccountGuard.IsUserKey(item.Key) ? "A new local account appeared: " : "A new administrator appeared: ") + item.Name + "\r\n" + item.Detail,
            baselineConcern: null);
    }

    private void ScanDefender()
    {
        var (exclusions, prefs) = SystemQueries.ReadDefender();
        if (exclusions is not null)
            ScanDefenderExclusions(exclusions);
        if (prefs is not null)
            ScanDefenderSettings(prefs);
    }

    private void ScanDefenderExclusions(IReadOnlyList<DefenderExclusion> exclusions)
    {
        var own = _host.OwnExclusions;
        Handle(GuardKind.DefenderExclusions, exclusions.Select(DefenderGuard.ExclusionItem).ToList(), "Defender exclusion", (item, _) =>
            {
                var exclusion = DefenderGuard.FromKey(item.Key);
                return exclusion is not null && DefenderGuard.IsOwn(exclusion, own) ? GuardDecision.Allow : GuardDecision.NeutralizeAndAsk;
            },
            item =>
            {
                var exclusion = DefenderGuard.FromKey(item.Key);
                if (exclusion is null || !SystemQueries.RemoveExclusion(exclusion))
                    return null;
                var record = new QuarantineRecord { Kind = GuardKind.DefenderExclusions, Key = item.Key, Name = item.Name, Data = exclusion.Type.ToString() };
                QuarantineStore.Add(record);
                return new Neutralized("The exclusion was removed, so Defender scans it again.", null, record);
            },
            item => "A program added a Defender exclusion, so Defender would stop scanning:\r\n" + item.Note + ": " + item.Name,
            baselineConcern: item => "Existing " + item.Note + " exclusion: " + item.Name);
    }

    private void ScanDefenderSettings(Dictionary<string, string> prefs)
    {
        var items = prefs.Select(pair => DefenderGuard.PreferenceItem(pair.Key, pair.Value)).ToList();
        var reverts = new List<(string Name, string Before, string After)>();
        lock (_sync)
        {
            if (_ownChange.Contains(GuardKind.DefenderSettings))
                return;
            if (!_state.HasBaseline(GuardKind.DefenderSettings))
            {
                _state.SetBaseline(GuardKind.DefenderSettings, items);
                SaveState();
                return;
            }

            var known = _state.KnownFor(GuardKind.DefenderSettings);
            foreach (var (name, value) in prefs)
            {
                if (_pending.Contains(PendingKey(GuardKind.DefenderSettings, name)))
                    continue;
                if (_host.SelfChanges.IsOwn(nameof(GuardKind.DefenderSettings), name, value)
                    || _host.SelfChanges.IsOwn(nameof(GuardKind.DefenderSettings), name))
                {
                    known[name] = value;
                    continue;
                }

                if (!known.TryGetValue(name, out var before) || string.Equals(before, value, StringComparison.OrdinalIgnoreCase))
                {
                    known[name] = value;
                    continue;
                }

                if (name.Equals("DisableRealtimeMonitoring", StringComparison.OrdinalIgnoreCase) && _host.RealtimePausedByUs)
                {
                    known[name] = value;
                    continue;
                }

                if (!DefenderGuard.IsWeaker(name, before, value))
                {
                    known[name] = value;
                    continue;
                }

                _pending.Add(PendingKey(GuardKind.DefenderSettings, name));
                reverts.Add((name, before, value));
            }

            SaveState();
        }

        foreach (var (name, before, after) in reverts)
        {
            var eventKey = GuardKind.DefenderSettings + "|" + name;
            if (_host.SelfChanges.IsOwn(nameof(GuardKind.DefenderSettings), name, after)
                || _host.SelfChanges.IsOwn(nameof(GuardKind.DefenderSettings), name))
            {
                lock (_sync)
                {
                    _pending.Remove(PendingKey(GuardKind.DefenderSettings, name));
                    _state.KnownFor(GuardKind.DefenderSettings)[name] = after;
                    SaveState();
                }
                continue;
            }

            WindowsCommand.PowerShell(DefenderGuard.SetPreferenceCommand(name, before));
            var text = "Defender setting " + name + " was changed from " + before + " to " + after + ", which weakens protection. Serve and Protect put it back to " + before + ".";
            Alerted(GuardKind.DefenderSettings, "Defender setting put back", text, eventKey);
            var captured = (name, before, after);
            if (!_host.RateLimit.TryBeginPrompt(eventKey))
                continue;
            _ = Task.Run(() =>
            {
                try
                {
                    var mine = _host.AskYesNo("Defender setting changed", text + "\r\n\r\nDid you make this change yourself in Windows Security?");
                    if (mine)
                        WindowsCommand.PowerShell(DefenderGuard.SetPreferenceCommand(captured.name, captured.after));
                    lock (_sync)
                    {
                        _pending.Remove(PendingKey(GuardKind.DefenderSettings, captured.name));
                        _state.KnownFor(GuardKind.DefenderSettings)[captured.name] = mine ? captured.after : captured.before;
                        SaveState();
                    }

                    GuardJournal.Write(GuardKind.DefenderSettings, captured.name + (mine ? " change kept because you said it was you." : " stays at " + captured.before + "."));
                }
                finally
                {
                    _host.RateLimit.EndPrompt(eventKey);
                }
            });
        }
    }

    private void ScanRootCertificates()
    {
        var current = SystemQueries.ReadRootCertificates();
        var byKey = current.ToDictionaryFirst(RootCertificateGuard.Key, StringComparer.OrdinalIgnoreCase);
        Handle(GuardKind.RootCertificates, current.Select(RootCertificateGuard.ToItem).ToList(), "Root certificate",
            (_, _) => GuardDecision.NeutralizeAndAsk,
            item =>
            {
                var record = SystemQueries.QuarantineRoot(item);
                return record is null ? null : new Neutralized("It was copied to quarantine and removed from the trusted store.", null, record);
            },
            item => byKey.TryGetValue(item.Key, out var cert) ? RootCertificateGuard.Explain(cert) : item.Name,
            baselineConcern: null);
    }

    private void ScanIfeo()
    {
        Handle(GuardKind.DebuggerHijack, SystemQueries.ReadIfeoItems(), "Debugger hijack",
            (_, _) => GuardDecision.NeutralizeAndAsk,
            item =>
            {
                var record = SystemQueries.QuarantineIfeo(item);
                return record is null ? null : new Neutralized("The value was removed and saved so it can be put back.", null, record);
            },
            item =>
            {
                var (_, program, value) = IfeoGuard.ParseKey(item.Key);
                return IfeoGuard.Explain(program, value, item.Detail);
            },
            baselineConcern: item => item.Key.EndsWith("|Debugger", StringComparison.OrdinalIgnoreCase) || item.Key.EndsWith("|MonitorProcess", StringComparison.OrdinalIgnoreCase)
                ? item.Name + " = " + item.Detail
                : null);
    }

    private void ScanBrowserExtensions()
    {
        Handle(GuardKind.BrowserExtensions, SystemQueries.ReadBrowserExtensions().Select(BrowserExtensionGuard.ToItem).ToList(), "Browser extension",
            (_, change) => change.Type == GuardChangeType.Added ? GuardDecision.AlertOnly : GuardDecision.Allow,
            _ => null,
            item => "A new browser extension was installed: " + item.Name + "\r\n" + item.Detail + "\r\nExtensions can read every page you visit. If you did not add it, remove it in the browser's extensions page.",
            baselineConcern: null);
    }

    private void ScanRunBox()
    {
        var current = SystemQueries.ReadRunMru()
            .Select(pair => new GuardItem(GuardKind.PasteAndRun, pair.Key, PasteAndRunGuard.CleanRunMru(pair.Value), "Typed in the Run box", pair.Value))
            .ToList();
        Handle(GuardKind.PasteAndRun, current, "Run box command",
            (item, _) => PasteAndRunGuard.IsSuspiciousRunEntry(item.Fingerprint) ? GuardDecision.AlertOnly : GuardDecision.Allow,
            _ => null,
            item => "This command was pasted or typed into the Win+R Run box and looks like a paste-and-run trick:\r\n" + item.Name
                + "\r\nIf a web page told you to do this, it was a scam. Change passwords you typed recently and run a full Defender scan.",
            baselineConcern: null);
    }

    private void ScanRecovery()
    {
        if (DateTimeOffset.Now < _nextRecovery)
            return;
        _nextRecovery = DateTimeOffset.Now.Add(RecoveryInterval);
        var now = SystemQueries.ReadRecoveryState();
        RecoveryState before;
        lock (_sync)
        {
            if (!_state.HasBaseline(GuardKind.Recovery))
            {
                _state.SetBaseline(GuardKind.Recovery, RecoveryItems(now));
                SaveState();
                if (now.BootRecoveryEnabled == false || now.IgnoresBootFailures == true || now.WinReEnabled == false)
                {
                    _host.Report("Recovery was already off", "Before Serve and Protect first ran: " + RecoveryGuard.Describe(now)
                        + "\r\nIt was not changed. Use Backups → Turn recovery back on if you want it on.");
                }

                return;
            }

            before = StateFrom(_state.KnownFor(GuardKind.Recovery));
        }

        var regressions = RecoveryGuard.Regressions(before, now);
        foreach (var tamper in regressions)
        {
            SystemQueries.Repair(tamper);
            Alerted(GuardKind.Recovery, "Recovery turned back on", "Something tried to " + RecoveryGuard.Explain(tamper) + ". Serve and Protect turned it back on.");
        }

        var after = regressions.Count > 0 ? SystemQueries.ReadRecoveryState() : now;
        var stillOff = RecoveryGuard.Regressions(before, after);
        foreach (var tamper in stillOff)
            Alerted(GuardKind.Recovery, "Recovery could not be turned back on", "Serve and Protect tried to undo an attempt to " + RecoveryGuard.Explain(tamper) + " but Windows still reports it off. Open Backups and use Turn recovery back on, or ask for help.");

        var merged = new RecoveryState(
            after.BootRecoveryEnabled ?? before.BootRecoveryEnabled,
            after.IgnoresBootFailures ?? before.IgnoresBootFailures,
            after.WinReEnabled ?? before.WinReEnabled);
        lock (_sync)
        {
            _state.AcceptAll(GuardKind.Recovery, RecoveryItems(merged));
            SaveState();
        }
    }

    private void CheckBackupReminder()
    {
        if (DateTimeOffset.Now < _nextBackupCheck)
            return;
        _nextBackupCheck = DateTimeOffset.Now.AddHours(1);
        DateTimeOffset? last;
        lock (_sync)
            last = _state.LastBackupReminder;
        if (!BackupReminder.IsDue(last, DateTimeOffset.Now))
            return;
        var message = BackupReminder.Message(SystemQueries.ReadLastRestorePoint(), SystemQueries.ReadFileHistoryOn(), DateTimeOffset.Now);
        _host.Balloon("Backup reminder", message);
        lock (_sync)
        {
            _state.LastBackupReminder = DateTimeOffset.Now;
            _state.AddEvent(GuardKind.Backups, "Backup reminder", message, DateTimeOffset.Now);
            SaveState();
        }
    }

    // ---------- Shared flow ----------

    private void Handle(
        GuardKind kind,
        IReadOnlyList<GuardItem> current,
        string label,
        Func<GuardItem, GuardChange, GuardDecision> decide,
        Func<GuardItem, Neutralized?> neutralize,
        Func<GuardItem, string> explain,
        Func<GuardItem, string?>? baselineConcern)
    {
        var work = new List<(GuardChange Change, GuardDecision Decision)>();
        lock (_sync)
        {
            if (_ownChange.Contains(kind))
                return;
            var known = _state.KnownFor(kind);
            if (!_state.HasBaseline(kind))
            {
                _state.SetBaseline(kind, current);
                SaveState();
                var concerns = baselineConcern is null ? new List<string>() : current.Select(baselineConcern).Where(text => text is not null).Select(text => text!).ToList();
                if (concerns.Count > 0)
                    _host.Report(GuardText.Title(kind) + " to look at", GuardText.BaselineOnly + "\r\n\r\n" + string.Join("\r\n", concerns));
                return;
            }

            var keys = current.Select(item => item.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var key in known.Keys.Where(key => !keys.Contains(key) && !_pending.Contains(PendingKey(kind, key))).ToArray())
                known.Remove(key);

            foreach (var change in GuardDiff.Diff(known, current))
            {
                var pendingKey = PendingKey(kind, change.Item.Key);
                if (_pending.Contains(pendingKey))
                    continue;
                if (_state.IsTrusted(kind, change.Item.Key))
                {
                    _state.Accept(change.Item);
                    continue;
                }

                if (_host.SelfChanges.IsOwn(kind.ToString(), change.Item.Key, change.Item.Detail)
                    || _host.SelfChanges.IsOwn(kind.ToString(), change.Item.Key))
                {
                    _state.Accept(change.Item);
                    continue;
                }

                var decision = decide(change.Item, change);
                if (decision != GuardDecision.NeutralizeAndAsk)
                {
                    _state.Accept(change.Item);
                    if (decision == GuardDecision.Allow)
                        continue;
                }
                else
                {
                    _pending.Add(pendingKey);
                }

                work.Add((change, decision));
            }

            SaveState();
        }

        foreach (var (change, decision) in work)
        {
            var item = change.Item;
            var what = change.Type == GuardChangeType.Added ? "New " + label.ToLowerInvariant() : label + " changed";
            if (decision == GuardDecision.Allow)
                continue;
            if (decision == GuardDecision.AlertOnly)
            {
                Alerted(kind, what, explain(item));
                continue;
            }

            Neutralized? done = null;
            try
            {
                done = neutralize(item);
            }
            catch (Exception ex)
            {
                Log.Error(ex);
            }

            lock (_sync)
            {
                if (done?.After is not null)
                    _state.Accept(done.After);
                SaveState();
            }

            var details = explain(item) + "\r\n\r\n" + (done?.What ?? "Serve and Protect could not take it out of action, so it is still in place.")
                + "\r\n\r\nBlock keeps it out of action. Allow once puts it back. Trust puts it back and remembers it.";
            Alerted(kind, what, details);
            var capturedChange = change;
            var capturedDone = done;
            _ = Task.Run(() => Resolve(kind, capturedChange, capturedDone, what, details));
        }
    }

    private void Resolve(GuardKind kind, GuardChange change, Neutralized? done, string title, string details)
    {
        var eventKey = kind + "|" + change.Item.Key;
        if (!_host.RateLimit.TryBeginPrompt(eventKey))
            return;
        PromptChoice choice;
        try
        {
            choice = _host.Ask(new PromptRequest(title, details, OfferTrust: true, TrustLabel: "Trust this item",
                Vet: new VetFacts(VetCategory.SystemGuard, title + ": " + change.Item.Name, details, GuardKind: kind.ToString(), ItemKey: change.Item.Key)));
        }
        catch (Exception ex)
        {
            Log.Error(ex);
            choice = PromptChoice.Block;
        }
        finally
        {
            _host.RateLimit.EndPrompt(eventKey);
        }

        try
        {
            if (choice != PromptChoice.Block && done?.Record is not null)
                Undo(done.Record);
        }
        catch (Exception ex)
        {
            Log.Error("Could not put " + change.Item.Name + " back. " + ex.Message);
        }

        lock (_sync)
        {
            _pending.Remove(PendingKey(kind, change.Item.Key));
            if (choice == PromptChoice.Block)
            {
                if (done is null)
                    _state.Accept(change.Item);
            }
            else if (choice == PromptChoice.Trust)
            {
                _state.Trust(change.Item);
            }
            else
            {
                _state.Accept(change.Item);
            }

            SaveState();
        }

        GuardJournal.Write(kind, choice + " for " + change.Item.Name + " (" + change.Item.Detail + ")");
    }

    private void Undo(QuarantineRecord record)
    {
        switch (record.Kind)
        {
            case GuardKind.StartupEntries:
                if (StartupEntryGuard.IsFolderId(record.Key))
                {
                    if (record.FilePath is not null && record.Data is not null && File.Exists(record.FilePath) && !File.Exists(record.Data))
                        File.Move(record.FilePath, record.Data);
                }
                else
                {
                    RunValueRestored?.Invoke(record.Key);
                    RegistryGuard.RestoreRunValue(record.Key, record.Data ?? "");
                }

                break;
            case GuardKind.Services:
                if (int.TryParse(record.Extra, out var start))
                    SystemQueries.SetServiceStart(record.Key, start);
                break;
            case GuardKind.LocalAccounts:
                if (record.Extra == "user")
                    SystemQueries.SetUserEnabled(AccountGuard.SidOf(record.Key), true);
                else
                    SystemQueries.AddAdmin(AccountGuard.SidOf(record.Key));
                break;
            case GuardKind.DefenderExclusions:
                if (DefenderGuard.FromKey(record.Key) is DefenderExclusion exclusion)
                    SystemQueries.AddExclusion(exclusion);
                break;
            case GuardKind.RootCertificates:
                SystemQueries.RestoreRoot(record);
                break;
            case GuardKind.DebuggerHijack:
                SystemQueries.RestoreIfeo(record);
                break;
        }

        QuarantineStore.MarkRestored(record.Id);
    }

    private void Alerted(GuardKind kind, string title, string body, string? eventKey = null)
    {
        lock (_sync)
        {
            _state.AddEvent(kind, title, body, DateTimeOffset.Now);
            SaveState();
        }

        GuardJournal.Write(kind, title + ". " + body.Replace("\r\n", " ", StringComparison.Ordinal));
        var key = eventKey ?? kind + "|" + title;
        if (_host.RateLimit.AllowNotice(key))
        {
            _host.Balloon(title, body);
            if (AlertEmailPolicy.ShouldSend(SetupIniStore.Load().EmailOnlyOnMalware, malwareDetection: false))
                _host.Email(title, body);
        }
    }


    // ---------- Helpers ----------

    private List<GuardItem> ServiceItems(List<ServiceInfo> services)
    {
        var names = services.Select(service => service.Name).ToList();
        return services.Where(service => !ServiceGuard.IsPerUserInstance(service.Name, names)).Select(ServiceGuard.ToItem).ToList();
    }

    private List<GuardItem>? AccountItems()
    {
        var (users, admins) = SystemQueries.ReadAccounts();
        if (users.Count == 0)
            return null;
        var items = users.Select(AccountGuard.UserItem).ToList();
        if (admins is not null)
        {
            items.AddRange(admins.Select(AccountGuard.AdminItem));
        }
        else
        {
            lock (_sync)
            {
                items.AddRange(_state.KnownFor(GuardKind.LocalAccounts)
                    .Where(pair => AccountGuard.IsAdminKey(pair.Key))
                    .Select(pair => new GuardItem(GuardKind.LocalAccounts, pair.Key, AccountGuard.SidOf(pair.Key), "Administrator (not re-read)", pair.Value)));
            }
        }

        return items;
    }

    private static List<GuardItem> RecoveryItems(RecoveryState state) =>
    [
        new(GuardKind.Recovery, "BootRecovery", "Automatic recovery at boot", "bcdedit recoveryenabled", Flag(state.BootRecoveryEnabled)),
        new(GuardKind.Recovery, "BootFailures", "Boot failures ignored", "bcdedit bootstatuspolicy", Flag(state.IgnoresBootFailures)),
        new(GuardKind.Recovery, "WinRE", "Windows Recovery Environment", "reagentc", Flag(state.WinReEnabled)),
    ];

    private static RecoveryState StateFrom(IReadOnlyDictionary<string, string> known) =>
        new(Parse(known, "BootRecovery"), Parse(known, "BootFailures"), Parse(known, "WinRE"));

    private static bool? Parse(IReadOnlyDictionary<string, string> known, string key) =>
        known.TryGetValue(key, out var value) ? DefenderGuard.ParseBool(value) : null;

    private static string Flag(bool? value) => value switch { true => "True", false => "False", _ => "unknown" };

    private static string PendingKey(GuardKind kind, string key) => kind + "|" + key;

    private static string ResolveServiceBinary(string? imagePath)
    {
        var path = CommandPatterns.FirstToken(Environment.ExpandEnvironmentVariables(imagePath ?? "")).Trim('"');
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (path.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            path = Path.Combine(windows, path[12..]);
        else if (path.StartsWith(@"\??\", StringComparison.Ordinal))
            path = path[4..];
        else if (path.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase))
            path = Path.Combine(windows, path);
        return path;
    }

    private static GuardStateDocument LoadState()
    {
        try
        {
            if (File.Exists(AppPaths.GuardState))
                return JsonSerializer.Deserialize<GuardStateDocument>(File.ReadAllText(AppPaths.GuardState)) ?? new GuardStateDocument();
        }
        catch (Exception ex)
        {
            Log.Error("Guard baselines could not be read. They will be taken again, and existing items will only be reported. " + ex.Message);
        }

        return new GuardStateDocument();
    }

    private void SaveState()
    {
        try
        {
            AppPaths.Ensure();
            Directory.CreateDirectory(Path.GetDirectoryName(AppPaths.GuardState)!);
            AtomicFile.WriteAllText(AppPaths.GuardState, JsonSerializer.Serialize(_state, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch (Exception ex)
        {
            Log.Error("Guard baselines could not be saved. " + ex.Message);
        }
    }
}
