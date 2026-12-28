using System.Collections.Concurrent;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class GuardStatus
{
    public string Defender { get; init; } = "Starting.";
    public string Pause { get; init; } = "Real-time protection is on.";
    public string Hosts { get; init; } = "The hosts file is watched.";
    public string Dns { get; init; } = "DNS settings are watched.";
    public string Restore { get; init; } = "System Restore protection is on, including while a checked program is running.";
    public string Ransomware { get; init; } = ProductText.RansomwareWatch;
    public string Mail { get; init; } = "";
}

internal sealed record PromptRequest(
    string Title,
    string Details,
    bool OfferTrust,
    string? TrustLabel = null,
    VetFacts? Vet = null,
    string? BlockLabel = null,
    string? AllowLabel = null,
    string? Hint = null,
    PromptChoice FailureChoice = PromptChoice.Block);

internal enum PromptChoice
{
    Block,
    AllowOnce,
    Trust,
}

/// <summary>What the tray reported for one question. <see cref="Answered"/> is false when the window closed, timed out, or never appeared.</summary>
internal readonly record struct PromptAnswer(PromptChoice Choice, bool Answered, string? Reason = null);

/// <summary>A yes/no question. <see cref="Answered"/> is false when it timed out or the window was closed.</summary>
internal readonly record struct YesNoAnswer(bool Yes, bool Answered, string? Reason = null);

/// <summary>The security choice, plus whether the person actually made it.</summary>
internal readonly record struct PersonResult(PromptChoice Choice, bool Answered, string Outcome);

internal sealed partial class GuardEngine : IDisposable, IGuardHost, IGuardControl
{
    private readonly UserConfig _config;
    private readonly IGuardUi _ui;
    private readonly DefenderController _defender = new();
    private readonly PhishingGuard _phishing = PhishingGuard.LoadEmbedded();
    private readonly RansomwareDetector _ransomware = new();
    private readonly CredentialCheckServer _api;
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly ConcurrentQueue<PendingFile> _files = new();
    private readonly object _gate = new();
    private readonly Dictionary<int, TrackedProcess> _processes = new();
    private readonly HashSet<int> _blockedPids = new();
    private readonly HashSet<int> _announcedPids = new();
    private readonly HashSet<string> _acceptedRuns = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _promptedPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _contentRoots = new(StringComparer.OrdinalIgnoreCase);
    private int[] _lastBlockedSent = Array.Empty<int>();
    private bool _started;
    private Dictionary<string, string> _runSnapshot = new(StringComparer.OrdinalIgnoreCase);
    private string? _runHiveState;
    private readonly PromptDeduper<PromptChoice> _answers = new(PromptDeduper<PromptChoice>.DefaultWindow);
    private readonly HashSet<string> _unansweredBurst = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _missOutcome = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _burstSync = new();
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _askLocks = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _firewallBlockedPaths = new(StringComparer.OrdinalIgnoreCase);
    private System.Threading.Timer? _timer;
    private bool _paused;
    private string[] _pausePrograms = Array.Empty<string>();
    private PauseStateBody? _lastPauseState;
    private bool _defenderAgrees = true;
    private DateTimeOffset _nextPauseAttempt = DateTimeOffset.MinValue;
    private DateTimeOffset _nextShadowPoll = DateTimeOffset.MinValue;
    private int _lastShadowCount = -1;
    private bool _blockedToolRecently;
    private DateTimeOffset _blockedToolUntil = DateTimeOffset.MinValue;
    private InstallSession? _session;
    private GuardStatus _status = new();
    private bool _disposed;
    private bool _firstSnapshotDone;
    private bool _dnsPromptOpen;
    private DateTimeOffset _nextTaskScan = DateTimeOffset.MinValue;
    private DateTimeOffset _nextThreatScan = DateTimeOffset.MinValue;
    private DateTimeOffset? _threatBaseline;
    private Dictionary<string, string>? _taskFingerprints;
    private readonly HashSet<string> _tasksPending = new(StringComparer.OrdinalIgnoreCase);
    private readonly SystemGuardMonitor _monitor;
    private readonly ProcessStartWatcher _startWatcher;
    private readonly ConcurrentDictionary<int, byte> _inspected = new();
    private readonly ConcurrentDictionary<int, byte> _handled = new();
    private volatile string[] _ownExclusions = Array.Empty<string>();
    private bool? _tamperProtected;
    private bool _pauseRefused;
    private DateTimeOffset _nextTamperRead = DateTimeOffset.MinValue;
    private readonly SelfChangeLedger _selfChanges = new();
    private readonly AlertRateLimit _rateLimit = new();
    private readonly CancellationTokenSource _shutdown = new();
    private readonly Dictionary<string, DateTimeOffset> _dnsRevertedAt = new(StringComparer.OrdinalIgnoreCase);
    private readonly InstallSnapshotManager _snapshots;
    private AiVetter? _vetterInstance;
    private readonly ConcurrentDictionary<int, byte> _sessionPids = new();
    private DateTimeOffset _lastJournalSave = DateTimeOffset.MinValue;
    private DateTimeOffset _lastSessionFileEvent = DateTimeOffset.MinValue;
    private string? _lastSessionId;
    private DateTimeOffset _lastSessionEndedAt = DateTimeOffset.MinValue;

    public GuardEngine(UserConfig config, IGuardUi ui)
    {
        _config = config;
        _ui = ui;
        _api = new CredentialCheckServer(_phishing, url => Log.Info("Browser override for " + url));
        _monitor = new SystemGuardMonitor(this) { RunValueRestored = id => AcceptRunValue(id) };
        _startWatcher = new ProcessStartWatcher(OnProcessStarted);
        _snapshots = new InstallSnapshotManager(OnSnapshotReady, pid => _sessionPids.ContainsKey(pid))
        {
            ListedPrograms = () => _config.CheckedExecutables,
        };
        _ownExclusions = config.OwnDefenderExclusions.ToArray();
    }

    public GuardStatus Status => _status;

    public SystemGuardMonitor Monitor => _monitor;

    IGuardMonitor IGuardControl.Guards => _monitor;

    /// <summary>True once setup was finished and the guards started.</summary>
    public bool ProtectionRunning => _started && !_disposed;

    /// <summary>Whether Defender is paused or a temporary exclusion is active, and which checked programs caused it.</summary>
    public PauseStateBody PauseState => BuildPauseState();

    public UserConfig Config => _config;

    /// <summary>Tamper Protection as last read. Null when Defender did not answer.</summary>
    public bool? TamperProtected => _tamperProtected;

    public void AcceptRunValue(string id)
    {
        lock (_gate)
        {
            _acceptedRuns.Add(id);
            _runSnapshot = RegistryGuard.ReadRunValues();
        }
    }

    // ---------- IGuardHost ----------

    PromptChoice IGuardHost.Ask(PromptRequest request) => Ask(request);

    bool IGuardHost.AskYesNo(string title, string details)
    {
        return YesNo(title, details);
    }

    void IGuardHost.Balloon(string title, string body) => Balloon(title, body);

    void IGuardHost.Report(string title, string body) => Notify(title, body);

    void IGuardHost.Email(string subject, string body) => Alert(subject, body);

    CreatorInfo? IGuardHost.RecentCreator()
    {
        TrackedProcess? creator;
        lock (_gate)
            creator = RecentCandidate();
        if (creator is null)
            return null;
        var identity = IdentityOf(creator);
        return new CreatorInfo(creator.Path, identity.Publisher, identity.UserTrusted, ActivityPolicy.IsWindowsComponent(identity));
    }

    bool IGuardHost.RealtimePausedByUs => _paused;

    IReadOnlyList<string> IGuardHost.OwnExclusions => _ownExclusions;

    SelfChangeLedger IGuardHost.SelfChanges => _selfChanges;

    AlertRateLimit IGuardHost.RateLimit => _rateLimit;

    private void Balloon(string title, string body)
    {
        try
        {
            _ui.Balloon(title, body);
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }
    }

    public void Start()
    {
        if (_started || _disposed)
            return;
        if (!SetupIniStore.ProtectionMayStart(_config))
        {
            Log.Info("Setup is not finished, so protection was not started.");
            return;
        }

        _started = true;

        AppPaths.Ensure();
        EnsureHostsBaseline();
        EnsureDnsBaseline();
        _runSnapshot = RegistryGuard.ReadRunValues();
        _runHiveState = UserScope.HiveState();
        StartWatchers();
        _ = Task.Run(LiftWrongBlocks);
        _ = Task.Run(PurgeDefenderRecords);
        try
        {
            _api.Start();
        }
        catch (Exception ex)
        {
            Log.Error("Local credential check did not start. The extension will use its own copy of the rules. " + ex.Message);
        }

        _ = Task.Run(InitializeDefenderAsync);
        _timer = new System.Threading.Timer(_ => Tick(), null, 1000, 1000);
        _startWatcher.Start();
        try
        {
            _snapshots.Start(ProcessInspector.Snapshot().Select(row => row.Path));
        }
        catch (Exception ex)
        {
            Log.Error("Install snapshots did not start. " + ex.Message);
        }

        _monitor.Start();
        Log.Info(ProductText.Name + " is running. " + ProductText.AddsToDefender);
        PublishPauseState();
    }

    /// <summary>A tray window saved the user's choices (installed build). Applied under the engine lock, then saved.</summary>
    public void ApplyUserSettings(UserSettingsPatch patch)
    {
        lock (_gate)
        {
            _config.Apply(patch);
            _config.WriteFile();
            _nextPauseAttempt = DateTimeOffset.MinValue;
        }

        Log.Info("Settings from the tray were saved.");
    }

    public void UpdateCheckedPrograms(IReadOnlyList<string> paths)
    {
        lock (_gate)
        {
            _config.CheckedExecutables = paths.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            _config.Save();
            _nextPauseAttempt = DateTimeOffset.MinValue;
        }
    }

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        PublishPauseState();
        try
        {
            _shutdown.Cancel();
        }
        catch
        {
            // Already cancelled.
        }

        try { _timer?.Dispose(); } catch (Exception ex) { Log.Error(ex); }
        try { _monitor.Dispose(); } catch (Exception ex) { Log.Error(ex); }
        try { _startWatcher.Dispose(); } catch (Exception ex) { Log.Error(ex); }
        foreach (var watcher in _watchers)
        {
            try { watcher.Dispose(); } catch (Exception ex) { Log.Error(ex); }
        }
        try { _api.Dispose(); } catch (Exception ex) { Log.Error(ex); }
        try { _snapshots.Dispose(); } catch (Exception ex) { Log.Error(ex); }

        // Never call GetResult on the UI thread: EnableRealtime is async and can deadlock there,
        // which used to leave the process running after the tray icon was already gone.
        try
        {
            var cleanup = Task.Run(() =>
            {
                _selfChanges.Note(nameof(GuardKind.DefenderSettings), "DisableRealtimeMonitoring", "False");
                _defender.EnableRealtimeAsync(_tamperProtected).ConfigureAwait(false).GetAwaiter().GetResult();
                foreach (var key in _config.OwnDefenderExclusions.ToArray())
                {
                    if (DefenderGuard.FromKey(key) is DefenderExclusion exclusion)
                        _selfChanges.Note(nameof(GuardKind.DefenderExclusions), exclusion.Key, exclusion.Value);
                }
                RemoveOwnExclusions(_config);
            });
            if (!cleanup.Wait(AppExitPolicy.ShutdownTimeout))
                Log.Error("Defender cleanup did not finish within " + (int)AppExitPolicy.ShutdownTimeout.TotalSeconds + " seconds.");
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }
    }

    /// <summary>Removes Serve and Protect's temporary program exclusions. Used on exit, by the watchdog and by Uninstall.</summary>
    public static void RemoveOwnExclusions(UserConfig config)
    {
        foreach (var key in config.OwnDefenderExclusions.ToArray())
        {
            if (DefenderGuard.FromKey(key) is DefenderExclusion exclusion)
                SystemQueries.RemoveExclusion(exclusion);
        }

        if (config.OwnDefenderExclusions.Count > 0)
        {
            config.OwnDefenderExclusions.Clear();
            config.Save();
        }
    }

    private async Task InitializeDefenderAsync()
    {
        if (_disposed || _shutdown.IsCancellationRequested)
            return;
        if (!SetupIniStore.ProtectionMayStart(_config))
            return;
        try
        {
            if (_config.PreviousControlledFolderAccess is null)
            {
                _config.PreviousControlledFolderAccess = await _defender.ReadControlledFolderAccessAsync();
                _config.Save();
            }

            await AllowOwnExecutableAsync();
            if (_config.ControlledFolderAccessWanted)
            {
                _selfChanges.Note(nameof(GuardKind.DefenderSettings), "EnableControlledFolderAccess", "1");
                await _defender.EnableControlledFolderAccessAsync();
            }
            foreach (var path in _config.ControlledFolderAllowedByUser.ToArray())
                await _defender.AllowApplicationAsync(path);
            EnsureCanaries();
            _tamperProtected = SystemQueries.ReadTamperProtection();
            _nextTamperRead = DateTimeOffset.Now.AddMinutes(5);
            ApplyRecommendedAsrOnce();
            var detail = await _defender.EnableRealtimeAsync(_tamperProtected);
            Publish(detail, "Real-time protection is on until a checked program is running.", null);
        }
        catch (Exception ex)
        {
            Log.Error(ex);
            Publish("Defender could not be configured. " + ex.Message, "Real-time protection was not changed.", null);
        }
    }

    private void ApplyRecommendedAsrOnce()
    {
        if (!_config.RecommendedAsrWanted || _config.RecommendedAsrApplied)
            return;
        try
        {
            var before = SystemQueries.ReadAsr();
            _config.PreviousAsr ??= AsrRules.Recommended.ToDictionary(rule => rule.Id, rule => (int)AsrRules.ModeOf(before, rule.Id));
            var result = WindowsCommand.PowerShell(AsrRules.ApplyRecommendedScript());
            _config.RecommendedAsrApplied = result.Code == 0;
            _config.Save();
            GuardJournal.Write(GuardKind.DefenderSettings, result.Code == 0
                ? "Turned on the recommended attack surface reduction rules."
                : "Defender did not accept the attack surface reduction rules. " + result.StdErr.Trim());
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }
    }

    private void Tick()
    {
        if (_disposed || _shutdown.IsCancellationRequested)
            return;
        if (!SetupIniStore.ProtectionMayStart(_config))
            return;
        if (!System.Threading.Monitor.TryEnter(_gate))
            return;

        var ui = new List<Action>();
        try
        {
            RefreshProcesses();
            ApplyDefenderPause();
            ScanRestoreTools(ui);
            ScanRegistry(ui);
            ScanDns(ui);
            DrainFiles(ui);
            ScanWindows(ui);
            PollRestorePoints();
            FinishInstallSessionIfDone();
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }
        finally
        {
            System.Threading.Monitor.Exit(_gate);
        }

        foreach (var action in ui)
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

        try
        {
            MaybeScanTasks();
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }

        try
        {
            MaybeScanDefenderThreats();
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }
    }

    private void RefreshProcesses()
    {
        var seen = new HashSet<int>();
        foreach (var row in ProcessInspector.Snapshot())
        {
            seen.Add(row.Pid);
            if (_processes.TryGetValue(row.Pid, out var existing))
            {
                if (existing.Path.Length == 0)
                    existing.Path = row.Path;
                continue;
            }

            _processes[row.Pid] = row;
            if (_firstSnapshotDone)
            {
                EnforceBan(row.Path, row.Pid);
                TrackSessionChild(row.Pid, row.ParentPid);
                _snapshots.Enqueue(row.Pid, row.ParentPid, row.Path);
                InspectStartedProcess(row.Pid, row.ParentPid, row.Name, row.Path);
            }
        }

        foreach (var pid in _processes.Keys.Where(pid => !seen.Contains(pid)).ToArray())
        {
            _processes.Remove(pid);
            _inspected.TryRemove(pid, out _);
            _handled.TryRemove(pid, out _);
            _blockedPids.Remove(pid);
            _announcedPids.Remove(pid);
        }

        PublishBlocked();
        _firstSnapshotDone = true;
    }

    private void OnProcessStarted(int pid, int parentPid, string name)
    {
        if (_disposed)
            return;
        TrackSessionChild(pid, parentPid);
        _snapshots.Enqueue(pid, parentPid, null);
        InspectStartedProcess(pid, parentPid, name, null);
    }

    /// <summary>
    /// Recovery tampering and paste-and-run checks for a process that just started. Called from WMI
    /// process-start events and from the one-second poll; each process is checked once.
    /// </summary>
    private void InspectStartedProcess(int pid, int parentPid, string name, string? path)
    {
        var file = WinPath.FileName(string.IsNullOrEmpty(path) ? name : path);
        var watched = RecoveryGuard.WatchedPrograms.Contains(file) || PasteAndRunGuard.IsWatchedProgram(file);
        if (!watched || pid == Environment.ProcessId || !_inspected.TryAdd(pid, 0))
            return;

        var commandLine = ProcessInspector.QueryCommandLine(pid);
        var fullPath = string.IsNullOrEmpty(path) ? ProcessInspector.QueryPath(pid) : path;
        var parentPath = parentPid > 0 ? ProcessInspector.QueryPath(parentPid) : "";
        if (string.IsNullOrWhiteSpace(commandLine))
            return;

        var tamper = RecoveryGuard.Classify(commandLine);
        if (tamper != RecoveryTamper.None)
        {
            _handled.TryAdd(pid, 0);
            var killed = false;
            if (!RansomwareDetector.IsProtectedFromTermination(fullPath))
            {
                ProcessInspector.KillTree(pid);
                killed = true;
            }

            SystemQueries.Repair(tamper);
            var text = (fullPath.Length > 0 ? fullPath : name) + " tried to " + RecoveryGuard.Explain(tamper) + ".\r\nCommand: " + commandLine
                + "\r\n" + (killed ? "It was stopped." : "It could not be stopped.")
                + (RecoveryGuard.RepairCommands(tamper).Count > 0 ? " The setting was turned back on." : " Deleted copies cannot be brought back, which is why the program is stopped as early as possible.")
                + "\r\nParent program: " + (parentPath.Length > 0 ? parentPath : "unknown");
            _monitor.RecordEvent(GuardKind.Recovery, "Recovery tampering stopped", text);
            Balloon("Recovery tampering stopped", text);
            Alert("Recovery tampering stopped", text);
            _blockedToolRecently = true;
            _blockedToolUntil = DateTimeOffset.Now.AddMinutes(2);
            _monitor.RequestRecoveryCheck();
            return;
        }

        var verdict = PasteAndRunGuard.Evaluate(fullPath.Length > 0 ? fullPath : name, commandLine, parentPath);
        if (!verdict.Block)
            return;
        _handled.TryAdd(pid, 0);
        ProcessInspector.KillTree(pid);
        var body = verdict.Reason + "\r\n\r\nThe command was stopped. This is what it tried to run:\r\n" + commandLine
            + "\r\n\r\nIf a web page told you to press Win+R and paste this, close that page. It is a scam.";
        _monitor.RecordEvent(GuardKind.PasteAndRun, "Paste-and-run command stopped", body);
        Balloon("Paste-and-run command stopped", verdict.Reason);
        Alert("Paste-and-run command stopped", body);
        Notify("Paste-and-run command stopped", body);
    }

    private void ApplyDefenderPause()
    {
        try
        {
        _tamperProtected = SystemQueries.ReadTamperProtection() ?? _tamperProtected;
        _nextTamperRead = DateTimeOffset.Now.AddMinutes(5);

        var runningChecked = _config.CheckedExecutables
            .Where(path => _processes.Values.Any(process => WinPath.SamePath(process.Path, path)))
            .ToArray();
        _pausePrograms = runningChecked;
        var wanted = runningChecked.Length > 0;
        // Re-read Tamper Protection immediately. IsTamperProtected can be False while the
        // registry still says protection is on, and a stale False must not trigger a pause.
        var strategy = _pauseRefused ? PauseStrategy.ExcludeRunningProgram : DefenderGuard.ChoosePauseStrategy(_tamperProtected);

        // Tamper Protection on, unknown, or previously refused: never call DisableRealtimeMonitoring.
        if (strategy != PauseStrategy.PauseRealtime)
        {
            if (wanted)
                SyncProgramExclusions(runningChecked);
            else if (_config.OwnDefenderExclusions.Count > 0)
                SyncProgramExclusions(Array.Empty<string>());
            return;
        }

        if (!wanted && _config.OwnDefenderExclusions.Count > 0)
            SyncProgramExclusions(Array.Empty<string>());

        if (wanted == _paused && _defenderAgrees)
            return;
        if (DateTimeOffset.Now < _nextPauseAttempt)
            return;

        _nextPauseAttempt = DateTimeOffset.Now.AddSeconds(20);

        string detail;
        if (wanted)
        {
            _selfChanges.Note(nameof(GuardKind.DefenderSettings), "DisableRealtimeMonitoring", "True");
            detail = _defender.DisableRealtimeAsync().GetAwaiter().GetResult();
            _paused = detail.Contains("is paused", StringComparison.OrdinalIgnoreCase);
            _defenderAgrees = _paused;
            if (_paused)
            {
                foreach (var path in runningChecked)
                {
                    _defender.AllowApplicationAsync(path).GetAwaiter().GetResult();
                    if (!_config.ControlledFolderAllowed.Contains(path, StringComparer.OrdinalIgnoreCase))
                        _config.ControlledFolderAllowed.Add(path);
                }

                _config.Save();
            }
            else
            {
                // Windows ignored the request, which is what Tamper Protection does. Use the program exclusion instead.
                _pauseRefused = true;
                _defenderAgrees = true;
                _nextPauseAttempt = DateTimeOffset.MinValue;
                Log.Info(DefenderGuard.TamperExplanation);
                SyncProgramExclusions(runningChecked);
                return;
            }
        }
        else
        {
            _selfChanges.Note(nameof(GuardKind.DefenderSettings), "DisableRealtimeMonitoring", "False");
            detail = _defender.EnableRealtimeAsync().GetAwaiter().GetResult();
            _paused = false;
            _defenderAgrees = detail.Contains("is on", StringComparison.OrdinalIgnoreCase);
            RemoveTemporaryFolderAllowances();
        }

        var pauseText = _paused
            ? "Real-time protection is paused because a checked program is running: " + string.Join(", ", runningChecked.Select(WinPath.FileName))
            : "Real-time protection is on. Mod downloads and installs are not exempt.";
        Publish(detail, pauseText, null);
        if (_defenderAgrees)
            _nextPauseAttempt = DateTimeOffset.MinValue;
        }
        finally
        {
            PublishPauseState();
        }
    }

    /// <summary>
    /// Keeps one Defender process exclusion per running checked program, and none for programs that closed.
    /// The exclusion is recorded as Serve and Protect's own before it is added, so the exclusion guard leaves it alone.
    /// </summary>
    private void SyncProgramExclusions(IReadOnlyList<string> runningChecked)
    {
        var wanted = runningChecked.Select(path => new DefenderExclusion(ExclusionType.Process, path).Key).ToList();
        var changed = false;
        foreach (var key in wanted)
        {
            if (_config.OwnDefenderExclusions.Any(own => DefenderGuard.SameExclusion(own, key)))
                continue;
            if (DateTimeOffset.Now < _nextPauseAttempt)
                return;
            _config.OwnDefenderExclusions.Add(key);
            _ownExclusions = _config.OwnDefenderExclusions.ToArray();
            _config.Save();
            var exclusion = DefenderGuard.FromKey(key)!;
            _selfChanges.Note(nameof(GuardKind.DefenderExclusions), exclusion.Key, exclusion.Value);
            if (!SystemQueries.AddExclusion(exclusion))
            {
                Log.Error("Defender did not accept the temporary exclusion for " + exclusion.Value + ".");
                _nextPauseAttempt = DateTimeOffset.Now.AddSeconds(20);
            }

            if (!_config.ControlledFolderAllowedByUser.Contains(exclusion.Value, StringComparer.OrdinalIgnoreCase)
                && !_config.ControlledFolderAllowed.Contains(exclusion.Value, StringComparer.OrdinalIgnoreCase))
            {
                _defender.AllowApplicationAsync(exclusion.Value).GetAwaiter().GetResult();
                _config.ControlledFolderAllowed.Add(exclusion.Value);
            }

            GuardJournal.Write(GuardKind.DefenderExclusions, "Temporary exclusion added while it runs: " + exclusion.Value);
            changed = true;
        }

        foreach (var key in _config.OwnDefenderExclusions.ToArray())
        {
            if (wanted.Any(item => DefenderGuard.SameExclusion(item, key)))
                continue;
            if (DefenderGuard.FromKey(key) is DefenderExclusion exclusion)
            {
                _selfChanges.Note(nameof(GuardKind.DefenderExclusions), exclusion.Key, exclusion.Value);
                SystemQueries.RemoveExclusion(exclusion);
                GuardJournal.Write(GuardKind.DefenderExclusions, "Temporary exclusion removed because the program closed: " + exclusion.Value);
            }

            _config.OwnDefenderExclusions.Remove(key);
            changed = true;
        }

        if (!changed)
            return;
        if (wanted.Count == 0)
            RemoveTemporaryFolderAllowances();
        _ownExclusions = _config.OwnDefenderExclusions.ToArray();
        _config.Save();
        var text = wanted.Count == 0
            ? "Real-time protection is on. Mod downloads and installs are not exempt."
            : "Tamper Protection is on, so antivirus stays on. Defender skips only " + string.Join(", ", runningChecked.Select(WinPath.FileName)) + " while it runs.";
        Publish(_status.Defender, text, null);
    }

    private void RemoveTemporaryFolderAllowances()
    {
        foreach (var path in _config.ControlledFolderAllowed.ToArray())
        {
            if (!_config.ControlledFolderAllowedByUser.Contains(path, StringComparer.OrdinalIgnoreCase))
                _defender.RemoveAllowedApplicationAsync(path).GetAwaiter().GetResult();
        }

        _config.ControlledFolderAllowed.Clear();
        _config.Save();
    }

    private void ScanRestoreTools(List<Action> ui)
    {
        if (RegistryGuard.RevertSystemRestoreDisable())
        {
            ui.Add(() => Notify("System Restore was turned back on", "A program set the System Restore disable flag. Serve and Protect cleared it. This protection stays on while a checked program is running."));
            Alert("System Restore was turned back on", "The disable flag was cleared.");
        }

        foreach (var process in _processes.Values.ToArray())
        {
            if (_handled.ContainsKey(process.Pid))
                continue;
            var file = WinPath.FileName(process.Path.Length > 0 ? process.Path : process.Name);
            var interesting = file is "vssadmin.exe" or "diskshadow.exe" or "wmic.exe" or "powershell.exe" or "pwsh.exe" or "cmd.exe" or "wbadmin.exe";
            if (!interesting)
                continue;

            ProcessInspector.EnsureCommandLine(process);
            ProcessInspector.EnsureIdentity(process);
            var actor = new ProcessActor(process.Path, process.CommandLine, process.Publisher, process.SignatureValid, ParentPath(process));
            var failClosed = string.IsNullOrWhiteSpace(process.CommandLine) && file is "vssadmin.exe" or "diskshadow.exe";
            if (!failClosed && !RestorePointGuard.ShouldBlock(actor))
                continue;

            Log.Info("Blocked a System Restore tool: " + process.Path + " " + process.CommandLine);
            if (!RansomwareDetector.IsProtectedFromTermination(process.Path))
                ProcessInspector.KillTree(process.Pid);
            _blockedToolRecently = true;
            _blockedToolUntil = DateTimeOffset.Now.AddMinutes(2);
            ui.Add(() => Notify("System Restore tool stopped", process.Path + " tried to delete restore points or turn System Restore off. It was stopped."));
            Alert("System Restore tool stopped", process.Path);
        }
    }

    private void ScanRegistry(List<Action> ui)
    {
        var current = RegistryGuard.ReadRunValues();
        var hive = UserScope.HiveState();
        switch (UserHivePolicy.Next(_runHiveState, hive))
        {
            case UserHivePolicy.Step.Skip:
                // The user's hive is not loaded, so their Run values read as missing. Keep the last known ones.
                foreach (var pair in _runSnapshot.Where(pair => pair.Key.StartsWith("HKCU|", StringComparison.OrdinalIgnoreCase)))
                    current.TryAdd(pair.Key, pair.Value);
                break;
            case UserHivePolicy.Step.Rebaseline:
                // Sign-in (or another user): their existing startup entries are not new.
                _runHiveState = hive;
                foreach (var pair in current.Where(pair => pair.Key.StartsWith("HKCU|", StringComparison.OrdinalIgnoreCase)))
                    _runSnapshot[pair.Key] = pair.Value;
                Log.Info("The signed-in user's startup entries were read as the starting point (" + current.Count(pair => pair.Key.StartsWith("HKCU|", StringComparison.OrdinalIgnoreCase)) + " entries); they are not treated as new.");
                break;
        }

        _runHiveState = hive;
        foreach (var (id, data) in current)
        {
            if (_runSnapshot.ContainsKey(id) || _acceptedRuns.Contains(id))
                continue;

            var candidate = RecentCandidate();
            if (candidate is null)
            {
                if (id.Contains("Winlogon", StringComparison.OrdinalIgnoreCase))
                {
                    Log.Info("A Winlogon value changed and the writer was not identified, so it was left in place: " + id);
                    ui.Add(() => Notify("Winlogon changed", id + " changed and Serve and Protect could not tell which program did it. It was not deleted, because removing Shell or Userinit can make Windows unusable."));
                    continue;
                }

                if (StartupEntryGuard.IsOwn(id, data))
                    continue;
                var unattributed = SystemQueries.QuarantineStartup(StartupEntryGuard.RegistryItem(id, data), "Writer not identified");
                var unattributedId = id;
                var unattributedData = data;
                ui.Add(() => ResolveStartupWithoutWriter(unattributedId, unattributedData, unattributed));
                continue;
            }

            ProcessInspector.EnsureIdentity(candidate);
            var identity = IdentityOf(candidate);
            var decision = ActivityPolicy.Decide(identity, SensitiveAction.RegistryPersistence);
            if (decision == ActivityDecision.Allow)
            {
                Log.Info("Allowed startup entry from " + candidate.Path + ": " + id);
                continue;
            }

            var quarantined = SystemQueries.QuarantineStartup(StartupEntryGuard.RegistryItem(id, data), "Added by " + candidate.Path);
            if (quarantined is null)
                RegistryGuard.DeleteRunValue(id);
            if (!RansomwareDetector.IsProtectedFromTermination(candidate.Path))
                ProcessInspector.Suspend(candidate.Pid);
            var capturedId = id;
            var capturedData = data;
            var captured = candidate;
            GuardJournal.Write(GuardKind.StartupEntries, "Quarantined startup entry " + id + " = " + data + " from " + candidate.Path);
            Balloon("Startup entry quarantined", capturedId + "\r\n" + capturedData);
            Alert("Startup entry quarantined", candidate.Path + " added " + capturedId + " = " + capturedData);
            ui.Add(() => ResolvePrompt(captured, "Startup entry", "It added a startup entry. It was moved to quarantine:\r\n" + capturedId + "\r\n" + capturedData + "\r\n" + CommandPatterns.Explain(CommandPatterns.Classify(capturedData)), SensitiveAction.RegistryPersistence, () =>
            {
                // Accept first: the Run key is checked every second, and a restored value must not look new.
                lock (_gate)
                    _acceptedRuns.Add(capturedId);
                RegistryGuard.RestoreRunValue(capturedId, capturedData);
                if (quarantined is not null)
                    QuarantineStore.MarkRestored(quarantined.Id);
            }, itemKey: capturedId));
        }

        _runSnapshot = current;
        if (_session is not null)
            _session.LatestRun = current;
    }

    private void ResolveStartupWithoutWriter(string id, string data, QuarantineRecord? record)
    {
        var details = "A startup entry was added and Serve and Protect could not tell which program wrote it. "
            + (record is null ? "It could not be quarantined." : "It was moved to quarantine.")
            + "\r\n\r\n" + id + "\r\n" + data + "\r\n" + CommandPatterns.Explain(CommandPatterns.Classify(data));
        GuardJournal.Write(GuardKind.StartupEntries, "Quarantined unattributed startup entry " + id + " = " + data);
        _monitor.RecordEvent(GuardKind.StartupEntries, "Startup entry quarantined", details);
        Balloon("Startup entry quarantined", id);
        Alert("Startup entry quarantined", details);
        var choice = Ask(new PromptRequest("Startup entry", details, OfferTrust: false,
            Vet: new VetFacts(VetCategory.StartupEntry, "Startup entry " + id, details, GuardKind: nameof(GuardKind.StartupEntries), ItemKey: id)));
        if (choice == PromptChoice.Block)
            return;
        lock (_gate)
            _acceptedRuns.Add(id);
        RegistryGuard.RestoreRunValue(id, data);
        if (record is not null)
            QuarantineStore.MarkRestored(record.Id);
        GuardJournal.Write(GuardKind.StartupEntries, "You allowed startup entry " + id);
    }

    private void ScanDns(List<Action> ui)
    {
        List<DnsNicBaseline> current;
        try
        {
            current = ReadDns();
        }
        catch (Exception ex)
        {
            Log.Error("DNS could not be read. " + ex.Message);
            return;
        }

        var baseline = _config.DnsBaselines.Select(ToState).ToList();
        var now = current.Select(ToState).ToList();
        var merged = DnsGuardPolicy.MergeNewAdapters(baseline, now);
        if (merged.Count != baseline.Count)
        {
            // A new physical adapter appeared (dock, USB Wi-Fi). Remember it; that is not a change.
            _config.DnsBaselines = merged.Select(FromState).ToList();
            _config.Save();
        }

        var changed = DnsGuardPolicy.ChangedAdapters(merged, now)
            .Where(item => !_dnsRevertedAt.TryGetValue(item.InterfaceName, out var at) || DateTimeOffset.Now - at > DnsGuardPolicy.RevertCooldown)
            .ToList();
        if (changed.Count == 0)
            return;

        var foreground = Foreground();
        var actor = HostsDnsGuard.ClassifyWriter(
            foreground?.Path,
            foreground?.CommandLine,
            isForeground: true,
            launchedByInteractiveUser: ParentIsInteractive(foreground));
        var decision = HostsDnsGuard.DecideDns(actor);
        if (decision == HostsDnsDecision.Accept)
        {
            AcceptDns(now);
            Log.Info("DNS change accepted from Windows Settings.");
            return;
        }

        if (decision == HostsDnsDecision.PromptUser)
        {
            if (_dnsPromptOpen)
                return;

            _dnsPromptOpen = true;
            var path = foreground?.Path ?? "an interactive program";
            var snapshot = now;
            var targets = changed;
            ui.Add(() =>
            {
                var mine = YesNo(
                    "DNS change",
                    "DNS settings changed while you were using " + path + ".\r\n\r\nWas this you?");
                lock (_gate)
                {
                    _dnsPromptOpen = false;
                    if (mine)
                    {
                        AcceptDns(snapshot);
                        return;
                    }

                    RevertDns(targets);
                }
            });
            return;
        }

        RevertDns(changed);
        ui.Add(() => Notify("DNS restored", "DNS settings changed outside Windows Settings, so they were restored. A program and a person in Settings are told apart by which window is in front."));
        Alert("DNS restored", "A program changed DNS settings. They were restored from the saved baseline.");
    }

    private void AcceptDns(IReadOnlyList<DnsAdapterState> now)
    {
        var merged = DnsGuardPolicy.MergeNewAdapters(now, _config.DnsBaselines.Select(ToState).ToList());
        _config.DnsBaselines = merged.Select(FromState).ToList();
        _config.Save();
    }

    private static DnsAdapterState ToState(DnsNicBaseline nic) => new(nic.InterfaceName, nic.Dhcp, nic.Addresses);

    private static DnsNicBaseline FromState(DnsAdapterState state) => new()
    {
        InterfaceName = state.InterfaceName,
        Dhcp = state.Dhcp,
        Addresses = state.Addresses.ToList(),
    };

    private void DrainFiles(List<Action> ui)
    {
        var count = 0;
        while (count < 200 && _files.TryDequeue(out var pending))
        {
            count++;
            HandleFile(pending, ui);
        }
    }

    private void HandleFile(PendingFile pending, List<Action> ui)
    {
        if (pending.JournalOnly)
        {
            if (_session is not null)
                RecordInstallFile(pending, null);
            return;
        }

        if (RansomwareDetector.IsCanary(pending.Path) || RansomwareDetector.IsCanary(pending.OldPath))
        {
            try
            {
                if (File.Exists(pending.Path))
                    File.SetAttributes(pending.Path, FileAttributes.Normal);
            }
            catch
            {
                // The canary may already be gone.
            }
        }

        if (pending.Kind is FileChangeKind.Created or FileChangeKind.Renamed or FileChangeKind.Changed)
            EnforceBan(pending.Path, 0);

        var writer = AttributeWriter(pending.Path) ?? AttributeWriter(pending.OldPath ?? "");
        var processPath = writer?.Path ?? "";
        var pid = writer?.Pid ?? 0;
        double? entropy = null;
        if (pending.Kind == FileChangeKind.Changed && IsUserContent(pending.Path))
            entropy = EntropyOf(pending.Path);

        if (IsUserContent(pending.Path) || IsUserContent(pending.OldPath ?? ""))
        {
            var verdict = _ransomware.Observe(new FileObservation(pid, processPath, pending.Path, pending.OldPath, entropy, pending.Kind, DateTimeOffset.Now, entropy is not null && IsTrustedBulkWriter(writer)));
            if (verdict is not null)
            {
                Log.Info("Ransomware signal: " + verdict.Detail + " process " + processPath);
                if (verdict.TerminateProcess)
                    ProcessInspector.KillTree(verdict.ProcessId);
                var body = verdict.Detail + "\r\nProcess: " + (processPath.Length == 0 ? "not identified" : processPath)
                    + "\r\n" + ProductText.NotPerfect;
                ui.Add(() => Notify("Possible encryption stopped", body));
                Alert("Possible encryption stopped", body, malwareDetection: true);
                // The Undo question is about the install that is running. When the writer is known and is not part of that
                // install, the question would blame the wrong program.
                if (pid <= 0 || _sessionPids.ContainsKey(pid))
                    OfferUndo("Possible encryption stopped");
                else
                    Log.Info("No Undo question: the writer " + processPath + " is not part of the install in progress.");
            }
        }

        if (_session is not null)
            RecordInstallFile(pending, writer);

        if (writer is null || !IsPayload(pending.Path) || pending.Kind == FileChangeKind.Deleted)
            return;
        if (!_promptedPaths.Add(WinPath.Normalize(pending.Path)))
            return;
        if (writer.Path.Length == 0)
            writer.Path = ProcessInspector.QueryPath(writer.Pid);  // once more: it may have been between steps
        if (writer.Path.Length == 0)
        {
            // Windows does not give this program's path (a protected or system process, or one that already
            // ended). Its publisher and hash cannot be read, so the question is about the new file itself, and a
            // program whose identity is unknown is never paused or stopped.
            HandleFileFromUnidentified(writer, pending.Path, ui);
            return;
        }
        if (WinPath.IsUnder(pending.Path, Path.GetDirectoryName(writer.Path) ?? ""))
            return;

        // Defender writes while it scans, cleans and quarantines. That is not an install and not a suspect.
        if (DefenderComponents.IsDefenderProgram(writer.Path))
            return;
        ProcessInspector.EnsureIdentity(writer);
        var identity = IdentityOf(writer);
        if (ActivityPolicy.Decide(identity, SensitiveAction.InstallerFileDrop) == ActivityDecision.Allow)
        {
            EnsureSession(writer);
            return;
        }

        if (!RansomwareDetector.IsProtectedFromTermination(writer.Path))
            ProcessInspector.Suspend(writer.Pid);
        var captured = writer;
        var path = pending.Path;
        ui.Add(() => ResolvePrompt(captured, "New program file", "It wrote a program file:\r\n" + path, SensitiveAction.InstallerFileDrop, null));
    }

    /// <summary>
    /// A program file written by a program Windows does not identify (seen 2026-12-22: Microsoft Edge's updater renamed
    /// msedge.exe to old_msedge.exe; the file's locker had no readable path, and the question showed an empty "Program:"
    /// line with "not signed" and no hash, which described nothing). The new file is judged instead: gone already, or
    /// validly signed by Microsoft, is logged and let through; anything else is asked about with the file's own facts.
    /// </summary>
    private void HandleFileFromUnidentified(TrackedProcess writer, string path, List<Action> ui)
    {
        var who = (writer.Name.Length > 0 ? writer.Name : "no name") + ", process id " + writer.Pid;
        if (!File.Exists(path))
        {
            Log.Info("New program file " + path + " from a program Windows did not identify (" + who + "): it is already gone, nothing to check.");
            return;
        }

        var signature = ProcessInspector.ReadSignature(path);
        if (signature.Valid && signature.Publisher is not null && signature.Publisher.Contains("Microsoft", StringComparison.OrdinalIgnoreCase))
        {
            Log.Info("Allowed without asking: new program file " + path + " is validly signed by " + signature.Publisher
                + "; Windows did not identify the program that wrote it (" + who + ").");
            return;
        }

        ui.Add(() => ResolveUnidentifiedFilePrompt(writer, path, who));
    }

    private void ResolveUnidentifiedFilePrompt(TrackedProcess writer, string path, string who)
    {
        // read again when asked: the file may have been finished or replaced while the question waited
        if (!File.Exists(path))
        {
            Log.Info("New program file " + path + " is gone before the question; nothing to ask.");
            return;
        }

        var signature = ProcessInspector.ReadSignature(path);
        var sha = ProcessInspector.HashFile(path);
        var source = ProcessInspector.ReadMotw(path);
        var details = "Program: Windows did not say which program wrote this file (" + who + ")."
            + "\r\nNothing was paused or stopped, because the program is not known."
            + "\r\n\r\nThe new file:\r\n" + path
            + "\r\nPublisher: " + (signature.Valid ? signature.Publisher ?? "signed, name unavailable" : "not signed or signature not valid")
            + "\r\nDownload source: " + (source ?? "not recorded by Windows")
            + "\r\nSHA-256: " + (sha ?? "could not be read (the file is in use)");
        var choice = Ask(new PromptRequest("New program file", details, false,
            BlockLabel: "Delete the file",
            Vet: new VetFacts(VetCategory.ProgramFile, "New program file: " + WinPath.FileName(path),
                "A program Windows did not identify (" + who + ") wrote a program file:\r\n" + path, path, signature.Publisher, signature.Valid, sha, source)));
        if (choice == PromptChoice.Block)
        {
            var result = BanFile(path, "newfile:" + WinPath.Normalize(path), null);
            Alert("Program file deleted", result);
            Log.Info("New program file blocked: " + result);
            return;
        }

        Log.Info(choice + " for new program file " + path + " (writer not identified: " + who + ")");
    }

    private void ScanWindows(List<Action> ui)
    {
        IReadOnlyList<DesktopWindow> windows;
        try
        {
            windows = _ui.Windows();
        }
        catch (Exception ex)
        {
            Log.Error("Could not list desktop windows. " + ex.Message);
            return;
        }

        foreach (var window in windows)
        {
            if (!_processes.TryGetValue(window.Pid, out var process) || IsOwnProcess(process))
                continue;

            ProcessInspector.EnsureIdentity(process);
            var samePid = windows.Where(item => item.Pid == window.Pid).ToList();
            var windowTexts = samePid.Select(item => ((item.Title ?? "") + "\n" + (item.Text ?? "")).Trim()).Where(item => item.Length > 0).ToList();
            ProcessInspector.EnsureCommandLine(process);
            var archivePrompt = ArchivePasswordBaitGuard.Evaluate(process.Path, window.Title, window.Text, process.CommandLine, windowTexts);
            if (archivePrompt.Detected && _announcedPids.Add(window.Pid + 2_000_000))
            {
                var captured = process;
                var hwnd = new IntPtr(window.Hwnd);
                var siblingHwnds = samePid.Select(item => new IntPtr(item.Hwnd)).ToList();
                ui.Add(() => AskAboutArchivePassword(captured, hwnd, siblingHwnds, windowTexts));
                continue;
            }

            var decision = MicrosoftSignInGuard.Evaluate(new WindowOwner(
                process.Path,
                process.Publisher,
                process.SignatureValid,
                window.Title,
                ParentPath(process),
                ParentOf(process)?.Publisher,
                window.Text));

            if (decision.Kind == SignInWindowKind.FakePrompt && _announcedPids.Add(window.Pid))
            {
                if (!RansomwareDetector.IsProtectedFromTermination(process.Path))
                    ProcessInspector.Suspend(process.Pid);
                RememberBlock(window.Pid, true);
                var hwnd = new IntPtr(window.Hwnd);
                var captured = process;
                ui.Add(() =>
                {
                    Notify("Fake Microsoft prompt blocked", decision.Reason + "\r\nWindow owner: " + captured.Path + "\r\nOpened by: " + (ParentPath(captured) ?? "unknown"));
                    var signInDetails = Describe(captured) + "\r\n\r\n" + decision.Reason + "\r\nOpened by: " + (ParentPath(captured) ?? "unknown");
                    var choice = Ask(new PromptRequest(
                        "Fake Microsoft sign-in",
                        signInDetails,
                        ActivityPolicy.CanRememberTrust(IdentityOf(captured)),
                        Vet: FactsFor(captured, VetCategory.FakeSignIn, "Fake Microsoft sign-in window", signInDetails)));
                    if (choice == PromptChoice.Block)
                    {
                        _ui.CloseWindow(hwnd);
                        BlockProgram(captured);
                    }
                    else
                    {
                        RememberBlock(captured.Pid, false);
                        ProcessInspector.Resume(captured.Pid);
                        if (choice == PromptChoice.Trust)
                            RememberTrust(captured);
                    }
                });
            }
            else if (decision.ShowOpener && _announcedPids.Add(window.Pid + 1_000_000))
            {
                var opener = ParentPath(process) ?? "unknown";
                Log.Info("Microsoft sign-in window owned by " + process.Path + " opened by " + opener + ". " + decision.Reason);
                if (decision.Kind == SignInWindowKind.BrowserWindow && _ui.ForegroundHwnd == new IntPtr(window.Hwnd))
                {
                    var url = _ui.ReadAddressBar(new IntPtr(window.Hwnd));
                    if (!string.IsNullOrWhiteSpace(url))
                    {
                        var verdict = _phishing.Evaluate(url);
                        if (verdict.Block)
                        {
                            RememberBlock(window.Pid, true);
                            ui.Add(() => Notify("Lookalike site", verdict.Reason + "\r\nOpened by: " + opener));
                        }
                        else
                        {
                            Log.Info("Browser sign-in address was not a lookalike (" + verdict.Host + "). Opened by " + opener + ".");
                        }
                    }
                    else
                    {
                        Log.Info("Browser sign-in address could not be read. Confirm the address yourself. Opened by " + opener + ".");
                    }
                }
            }
        }
    }

    private void AskAboutArchivePassword(TrackedProcess process, IntPtr hwnd, List<IntPtr> siblingHwnds, List<string> windowTexts)
    {
        ProcessInspector.EnsureCommandLine(process);
        ProcessInspector.EnsureIdentity(process);
        var archivePath = ArchivePasswordBaitGuard.ResolveArchivePath(
            process.CommandLine,
            windowTexts,
            File.Exists,
            ListFolderFiles,
            ArchiveSearchFolders());
        var plan = ArchivePasswordBaitGuard.PlanDeletion(archivePath, ListFolderFiles, File.Exists);
        var download = archivePath is null ? process.MotwUrl : ProcessInspector.ReadMotw(archivePath) ?? process.MotwUrl;
        var details = ArchivePasswordBaitGuard.DescribeAlert(
            process.Path,
            process.SignatureValid ? process.Publisher : null,
            plan.ArchivePath ?? archivePath,
            plan.Parts,
            download,
            plan.Problem);
        Notify(ArchivePasswordBaitGuard.AlertTitle, details);
        var choice = AskPerson(new PromptRequest(
            ArchivePasswordBaitGuard.AlertTitle,
            details,
            OfferTrust: false,
            BlockLabel: "Delete the archive",
            AllowLabel: "Keep it, this is mine",
            Hint: "Delete the archive sends the listed files to the Recycle Bin. Keep it if this is your own encrypted archive. The archive program is left running unless a file is locked during delete.",
            FailureChoice: PromptChoice.AllowOnce)).Choice;
        if (choice != PromptChoice.Block)
        {
            Log.Info("Password-locked archive kept: " + (plan.ArchivePath ?? archivePath ?? process.Path));
            return;
        }

        foreach (var window in siblingHwnds)
            _ui.CloseWindow(window);
        _ui.CloseWindow(hwnd);
        Thread.Sleep(300);

        var outcome = RecycleArchiveParts(plan.Parts, process);
        Notify("Archive delete result", outcome.Summary);
        Log.Info("Password-locked archive delete: " + outcome.Summary.Replace("\r\n", " | ", StringComparison.Ordinal));
    }

    private ArchiveDeleteOutcome RecycleArchiveParts(IReadOnlyList<string> parts, TrackedProcess archiveTool)
    {
        if (parts.Count == 0)
            return new ArchiveDeleteOutcome(Array.Empty<string>(), Array.Empty<string>(), "The archive file could not be identified, so nothing was deleted.");

        var first = RecycleListed(parts);
        if (first.Failed.Count == 0)
            return first;

        var locked = false;
        foreach (var part in parts.Where(File.Exists))
        {
            foreach (var pid in ProcessInspector.ProcessesLocking(part))
            {
                if (pid == Environment.ProcessId)
                    continue;
                var holder = ProcessInspector.QueryPath(pid);
                if (pid == archiveTool.Pid || ArchivePasswordBaitGuard.IsArchiveTool(holder))
                {
                    locked = true;
                    if (pid != archiveTool.Pid && !RansomwareDetector.IsProtectedFromTermination(holder))
                        ProcessInspector.KillTree(pid);
                }
            }
        }

        if (locked && !RansomwareDetector.IsProtectedFromTermination(archiveTool.Path))
            ProcessInspector.KillTree(archiveTool.Pid);
        if (locked)
            Thread.Sleep(400);

        var remaining = parts.Where(File.Exists).ToList();
        if (remaining.Count == 0)
        {
            var gone = parts.Where(part => !File.Exists(part)).ToList();
            return new ArchiveDeleteOutcome(gone, Array.Empty<string>(), ArchivePasswordBaitGuard.FormatDeleteSummary(gone, Array.Empty<string>()));
        }

        var retry = RecycleListed(remaining);
        var recycled = first.Recycled.Concat(retry.Recycled).Concat(parts.Where(part => !File.Exists(part))).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var failed = retry.Failed.Where(item => remaining.Any(part => item.StartsWith(part, StringComparison.OrdinalIgnoreCase))).ToList();
        return new ArchiveDeleteOutcome(recycled, failed, ArchivePasswordBaitGuard.FormatDeleteSummary(recycled, failed));
    }

    private ArchiveDeleteOutcome RecycleListed(IReadOnlyList<string> parts)
    {
        var allowed = new List<string>();
        var refused = new List<string>();
        foreach (var part in parts)
        {
            if (!QuarantineRules.SafeToDelete(part, Environment.GetFolderPath(Environment.SpecialFolder.Windows), AppContext.BaseDirectory))
                refused.Add(part + " (Windows or Serve and Protect files are not deleted)");
            else
                allowed.Add(part);
        }

        RecycleFilesReply reply;
        try
        {
            reply = allowed.Count == 0
                ? new RecycleFilesReply(new List<string>(), new List<RecycleFailure>())
                : _ui.RecycleFiles(allowed);
        }
        catch (Exception ex)
        {
            reply = new RecycleFilesReply(new List<string>(), allowed.Select(path => new RecycleFailure(path, ex.Message)).ToList());
        }

        var failed = refused.Concat(reply.Failed.Select(item => item.Path + " (" + item.Error + ")")).ToList();
        return new ArchiveDeleteOutcome(reply.Recycled, failed, ArchivePasswordBaitGuard.FormatDeleteSummary(reply.Recycled, failed));
    }

    private static IEnumerable<string> ListFolderFiles(string folder)
    {
        try
        {
            return Directory.Exists(folder) ? Directory.GetFiles(folder) : Array.Empty<string>();
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    private static IEnumerable<string> ArchiveSearchFolders()
    {
        var folders = new List<string>();
        void Add(string? path)
        {
            if (!string.IsNullOrWhiteSpace(path))
                folders.Add(path);
        }

        Add(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) is { Length: > 0 } profile
            ? Path.Combine(profile, "Downloads")
            : null);
        Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));

        try
        {
            var users = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\", "Users");
            if (Directory.Exists(users))
            {
                foreach (var user in Directory.GetDirectories(users))
                {
                    Add(Path.Combine(user, "Downloads"));
                    Add(Path.Combine(user, "Desktop"));
                    Add(Path.Combine(user, "Documents"));
                }
            }
        }
        catch
        {
            // Searching well-known folders is best-effort when the command line has no full path.
        }

        return folders;
    }

    private void PollRestorePoints()
    {
        if (DateTimeOffset.Now < _nextShadowPoll)
            return;
        _nextShadowPoll = DateTimeOffset.Now.AddMinutes(1);
        var result = WindowsCommand.PowerShell("(Get-ComputerRestorePoint | Measure-Object).Count");
        if (!int.TryParse(result.StdOut.Trim(), out var count))
            return;

        if (_lastShadowCount >= 0 && count < _lastShadowCount)
        {
            var actors = _processes.Values.Select(process =>
            {
                ProcessInspector.EnsureCommandLine(process);
                ProcessInspector.EnsureIdentity(process);
                return new ProcessActor(process.Path, process.CommandLine, process.Publisher, process.SignatureValid, ParentPath(process));
            });
            var explanation = RestorePointGuard.ExplainShadowLoss(actors, _blockedToolRecently && DateTimeOffset.Now < _blockedToolUntil);
            var text = explanation switch
            {
                ShadowLossKind.AttackToolRunning => "Restore points disappeared while a deletion tool was running.",
                ShadowLossKind.LikelyWindowsMaintenance => "Restore points disappeared while Windows storage management (the shadow-copy service or Disk Cleanup) was running. That was not treated as an attack.",
                _ => "Restore points disappeared without a user-mode deletion tool. Windows may have pruned them because restore storage was full. No process was stopped.",
            };
            Log.Info(text);
            if (explanation == ShadowLossKind.AttackToolRunning)
                Alert("Restore points removed", text);
        }

        _lastShadowCount = count;
        if (DateTimeOffset.Now > _blockedToolUntil)
            _blockedToolRecently = false;
    }

    private void ResolvePrompt(TrackedProcess process, string title, string change, SensitiveAction action, Action? undoAllow, string? itemKey = null)
    {
        // Questions wait in line. If the user trusted this program while this one waited (or the
        // program is now known to be a Windows component), it is not asked again.
        if (ActivityPolicy.Decide(IdentityOf(process), action) == ActivityDecision.Allow)
        {
            ProcessInspector.Resume(process.Pid);
            undoAllow?.Invoke();
            Log.Info("Allowed without asking (already trusted): " + process.Path + " after " + title);
            return;
        }

        EnsureSession(process);
        var category = action == SensitiveAction.RegistryPersistence ? VetCategory.StartupEntry : VetCategory.ProgramFile;
        var choice = Ask(new PromptRequest(title, Describe(process) + "\r\n\r\nWhat it changed:\r\n" + change, ActivityPolicy.CanRememberTrust(IdentityOf(process)),
            Vet: FactsFor(process, category, title + ": " + WinPath.FileName(process.Path), change)));
        if (choice == PromptChoice.Block)
        {
            BlockProgram(process);
            return;
        }

        ProcessInspector.Resume(process.Pid);
        undoAllow?.Invoke();
        if (choice == PromptChoice.Trust)
            RememberTrust(process);
        Log.Info(choice + " for " + process.Path + " after " + title);
    }

    private AiVetter Vetter => _vetterInstance ??= new AiVetter(() => _monitor);

    private PromptChoice Ask(PromptRequest request)
    {
        var key = PromptDeduper<PromptChoice>.SubjectKey(request.Vet?.Sha256, request.Vet?.Path, request.Vet?.ItemKey ?? request.Vet?.Title, request.Title + "\n" + request.Details);
        var gate = _askLocks.GetOrAdd(key, _ => new SemaphoreSlim(1, 1));
        try
        {
            gate.Wait(_shutdown.Token);
        }
        catch (OperationCanceledException)
        {
            return PromptChoice.Block; // Shutting down: the finding stays neutralized.
        }

        try
        {
            var remembered = request.Vet is { Sha256: { Length: > 0 } sha } facts
                && _config.IsTrusted(sha, facts.Path, facts.Publisher);
            PersonResult person = default;
            var (choice, from) = PromptFlow.Settle(
                remembered,
                PromptChoice.Trust,
                () => _answers.TryReuse(key, DateTimeOffset.Now, out var earlier) ? (true, earlier) : (false, default),
                () => Vet(request),
                () =>
                {
                    person = AskPerson(request);
                    return person.Choice;
                });
            if (from == PromptFlow.Source.Remembered)
                Log.Info("Not asked again: " + request.Title + " is trusted.");
            else if (from == PromptFlow.Source.Burst)
            {
                string? missed;
                lock (_burstSync)
                    missed = _unansweredBurst.Contains(key) ? _missOutcome.GetValueOrDefault(key) ?? BlockedReviewOutcome.TimedOut : null;
                if (missed is not null)
                {
                    Log.Info("Not asked again: " + request.Title + " was not answered a moment ago. The change stays blocked.");
                    NoteSibling(request, missed);
                }
                else
                {
                    Log.Info("Not asked again: " + request.Title + " was answered " + choice + " a moment ago.");
                    if (choice == PromptChoice.Block)
                        NoteSibling(request, BlockedReviewOutcome.KeptBlocked);
                }
            }
            else if (from == PromptFlow.Source.User)
            {
                lock (_burstSync)
                {
                    if (person.Answered)
                    {
                        _unansweredBurst.Remove(key);
                        _missOutcome.Remove(key);
                    }
                    else
                    {
                        _unansweredBurst.Add(key);
                        _missOutcome[key] = person.Outcome;
                    }
                }

                _answers.Record(key, choice, DateTimeOffset.Now, choice == PromptChoice.AllowOnce ? PromptDeduper<PromptChoice>.OneTimeWindow : _answers.Window);
            }

            return choice;
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>AI auto-vet. Null when it is off, not ready, failed or unsure: then the person is asked.</summary>
    private PromptChoice? Vet(PromptRequest request)
    {
        if (request.Vet is not { } facts)
            return null;
        try
        {
            var (outcome, record) = Vetter.Decide(facts, request.OfferTrust, _shutdown.Token);
            if (record is not null)
                RecordAiDecision(record);
            return outcome switch
            {
                AutoVetOutcome.Trust => PromptChoice.Trust,
                AutoVetOutcome.Block => PromptChoice.Block,
                _ => null,
            };
        }
        catch (Exception ex)
        {
            Log.Error("AI auto-vet failed; asking you instead. " + ex.Message);
            return null;
        }
    }

    private PersonResult AskPerson(PromptRequest request)
    {
        // Written down before the question is shown, so a timeout or a locked session cannot lose it.
        var review = BeginReview(request);
        try
        {
            var asked = _ui.Ask(request);
            if (!asked.Answered)
            {
                var outcome = MissReview(review, asked.Reason);
                return new PersonResult(request.FailureChoice, false, outcome);
            }

            FinishReview(review, asked.Choice);
            return new PersonResult(asked.Choice, true, "");
        }
        catch (Exception ex)
        {
            Log.Error("Could not ask about " + request.Title + ". The change stays blocked. " + ex.Message);
            var outcome = MissReview(review, ex.Message);
            return new PersonResult(request.FailureChoice, false, outcome);
        }
    }

    private void BlockProgram(TrackedProcess process)
    {
        bool already;
        lock (_gate)
            already = process.Path.Length > 0 && !_firewallBlockedPaths.Add(process.Path);
        if (process.Path.Length > 0 && !already)
        {
            var rule = "SAP-" + process.Pid + "-" + DateTime.UtcNow.ToString("HHmmss");
            var program = process.Path.Contains(' ', StringComparison.Ordinal)
                ? "program=\"" + process.Path + "\""
                : "program=" + process.Path;
            WindowsCommand.Run("netsh", new[] { "advfirewall", "firewall", "add", "rule", "name=" + rule, "dir=out", program, "action=block" });
            _config.FirewallRuleNames.Add(rule);
            _config.FirewallRuleTimes[rule] = DateTimeOffset.Now;
            _config.Save();
        }

        if (process.Path.Length == 0)
        {
            // unknown identity (often a protected Windows process): stopping it could stop Windows itself
            Alert("Program not stopped", "Windows did not say which program this is (" + process.Name + ", process id " + process.Pid + "), so it was not stopped.");
            return;
        }
        if (!RansomwareDetector.IsProtectedFromTermination(process.Path))
            ProcessInspector.KillTree(process.Pid);
        Alert("Program blocked", process.Path);
    }

    /// <summary>
    /// The user overrides an AI decision from the AI decisions window. "restore" undoes an AI block (puts the
    /// quarantined item back, or lifts the program's firewall block, and trusts it). "block" undoes an AI allow
    /// (forgets the trust and, for a program, blocks its network access).
    /// </summary>
    public string OverrideAiDecision(string id, string action)
    {
        var record = AiVetter.Load().FirstOrDefault(item => item.Id == id) ?? throw new InvalidOperationException("That AI decision was not found.");
        var restore = action.Equals("restore", StringComparison.OrdinalIgnoreCase);
        string message;
        if (Enum.TryParse<GuardKind>(record.GuardKind, out var kind) && !string.IsNullOrEmpty(record.ItemKey))
        {
            if (restore)
            {
                var quarantined = QuarantineStore.Find(kind, record.ItemKey);
                if (quarantined is not null)
                {
                    _monitor.RestoreFromWindow(quarantined);
                    message = record.Title + " was put back and is trusted.";
                }
                else if (kind == GuardKind.StartupEntries && record.ItemKey.Contains('|'))
                {
                    message = "Nothing is in quarantine for " + record.Title + ". It may already have been restored.";
                }
                else
                {
                    message = "Nothing is in quarantine for " + record.Title + ".";
                }
            }
            else
            {
                _monitor.Untrust(kind, record.ItemKey);
                message = record.Title + " is no longer trusted. The next change to it is caught again.";
            }
        }
        else if (!string.IsNullOrEmpty(record.Path))
        {
            lock (_gate)
            {
                if (restore)
                {
                    LiftFirewallBlocks(record.Path);
                    if (!string.IsNullOrWhiteSpace(record.Sha256))
                    {
                        _config.Trusted.RemoveAll(item => item.Sha256.Equals(record.Sha256, StringComparison.OrdinalIgnoreCase));
                        _config.Trusted.Add(new TrustedProgramRecord { Sha256 = record.Sha256, Path = record.Path, DisplayName = WinPath.FileName(record.Path), TrustedAt = DateTimeOffset.Now });
                    }

                    message = WinPath.FileName(record.Path) + " may connect again and is trusted. Run it again if it was closed.";
                }
                else
                {
                    if (!string.IsNullOrWhiteSpace(record.Sha256))
                        _config.Trusted.RemoveAll(item => item.Sha256.Equals(record.Sha256, StringComparison.OrdinalIgnoreCase));
                    var rule = "SAP-AI-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss");
                    WindowsCommand.Run("netsh", new[] { "advfirewall", "firewall", "add", "rule", "name=" + rule, "dir=out", "program=" + record.Path, "action=block" });
                    _config.FirewallRuleNames.Add(rule);
                    _config.FirewallRuleTimes[rule] = DateTimeOffset.Now;
                    message = WinPath.FileName(record.Path) + " is no longer trusted and cannot connect out. It is asked about again next time.";
                }

                _config.Save();
            }
        }
        else
        {
            message = "This decision has nothing that can be changed.";
        }

        record.Overridden = (restore ? "Restored" : "Blocked") + " by you at " + DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm");
        AiVetter.Save(record);
        Log.Info("AI decision overridden: " + record.Title + ". " + message);
        if (Enum.TryParse<GuardKind>(record.GuardKind, out var eventKind))
            _monitor.RecordEvent(eventKind, "You overrode the AI: " + record.Title, message);
        return message;
    }

    /// <summary>
    /// Earlier versions could block Windows' own programs (a sign-in looked like LogonUI writing startup
    /// entries) and added one rule per question. At start, lift Serve and Protect's own outbound blocks on
    /// Windows components, on its own files and on programs the user trusts, and drop duplicate rules.
    /// </summary>
    private void LiftWrongBlocks()
    {
        try
        {
            string[] rules;
            lock (_gate)
                rules = _config.FirewallRuleNames.ToArray();
            if (rules.Length == 0)
                return;
            var kept = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var removed = new List<string>();
            var gone = new List<string>();
            foreach (var rule in rules)
            {
                var shown = WindowsCommand.Run("netsh", new[] { "advfirewall", "firewall", "show", "rule", "name=" + rule, "verbose" });
                if (!shown.StdOut.Contains("Rule Name", StringComparison.OrdinalIgnoreCase))
                {
                    gone.Add(rule); // The rule is not in Windows Firewall any more; forget the name.
                    continue;
                }

                var program = ProgramOfRule(shown.StdOut);
                if (program is null)
                    continue;
                var signature = File.Exists(program) ? ProcessInspector.ReadSignature(program) : (false, null);
                var identity = new ProcessIdentity(program, ProcessInspector.HashFile(program), signature.Publisher, signature.Valid, null,
                    _config.IsTrusted(ProcessInspector.HashFile(program), program, signature.Publisher));
                var wrong = ActivityPolicy.IsWindowsComponent(identity) || identity.UserTrusted || ProgramTrust.IsSelf(program, AppContext.BaseDirectory) || IsOwnUpdater(program);
                if (!wrong && kept.Add(program))
                {
                    lock (_gate)
                        _firewallBlockedPaths.Add(program);
                    continue;
                }

                WindowsCommand.Run("netsh", new[] { "advfirewall", "firewall", "delete", "rule", "name=" + rule });
                removed.Add(rule + " (" + program + ")");
            }

            if (gone.Count > 0)
            {
                lock (_gate)
                {
                    _config.FirewallRuleNames.RemoveAll(name => gone.Contains(name, StringComparer.OrdinalIgnoreCase));
                    _config.Save();
                }

                Log.Info("Forgot " + gone.Count + " firewall rule name(s) that no longer exist in Windows Firewall: " + string.Join(", ", gone));
            }

            if (removed.Count == 0)
                return;
            lock (_gate)
            {
                foreach (var rule in removed.Select(text => text[..text.IndexOf(' ')]))
                    _config.FirewallRuleNames.RemoveAll(name => name.Equals(rule, StringComparison.OrdinalIgnoreCase));
                _config.Save();
            }

            Log.Info("Lifted " + removed.Count + " network block(s) that were wrong or duplicated: " + string.Join("; ", removed));
        }
        catch (Exception ex)
        {
            Log.Error("Could not check the old network blocks. " + ex.Message);
        }
    }

    /// <summary>The "Program:" line of "netsh advfirewall firewall show rule ... verbose".</summary>
    internal static string? ProgramOfRule(string netshOutput)
    {
        foreach (var raw in netshOutput.Replace("\r\n", "\n").Split('\n'))
        {
            var line = raw.Trim();
            if (!line.StartsWith("Program:", StringComparison.OrdinalIgnoreCase))
                continue;
            var value = line["Program:".Length..].Trim();
            return value.Length == 0 || value.Equals("Any", StringComparison.OrdinalIgnoreCase) ? null : value;
        }

        return null;
    }

    private void LiftFirewallBlocks(string path)
    {
        foreach (var rule in _config.FirewallRuleNames.ToArray())
        {
            var shown = WindowsCommand.Run("netsh", new[] { "advfirewall", "firewall", "show", "rule", "name=" + rule, "verbose" });
            if (shown.StdOut.Contains(path, StringComparison.OrdinalIgnoreCase))
            {
                WindowsCommand.Run("netsh", new[] { "advfirewall", "firewall", "delete", "rule", "name=" + rule });
                _config.FirewallRuleNames.Remove(rule);
            }
        }
    }

    private void RememberTrust(TrackedProcess process)
    {
        ProcessInspector.EnsureIdentity(process);
        if (string.IsNullOrWhiteSpace(process.Sha256) || !ActivityPolicy.CanRememberTrust(IdentityOf(process)))
            return;

        TrustList.Add(_config.Trusted, new TrustedProgramRecord
        {
            Sha256 = process.Sha256,
            Path = process.Path,
            Publisher = process.Publisher,
            DisplayName = WinPath.FileName(process.Path),
            TrustedAt = DateTimeOffset.Now,
        }, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        _config.Save();
    }

    private VetFacts FactsFor(TrackedProcess process, VetCategory category, string title, string whatChanged)
    {
        var identity = IdentityOf(process);
        return new VetFacts(category, title, whatChanged, identity.Path, identity.Publisher, identity.SignatureValid, identity.Sha256,
            identity.MarkOfTheWebUrl ?? ProcessInspector.ReadMotw(process.Path));
    }

    private ProcessIdentity IdentityOf(TrackedProcess process)
    {
        ProcessInspector.EnsureIdentity(process);
        return new ProcessIdentity(process.Path, process.Sha256, process.Publisher, process.SignatureValid, process.MotwUrl,
            _config.IsTrusted(process.Sha256, process.Path, process.Publisher) || ProgramTrust.IsSelf(process.Path, AppContext.BaseDirectory) || IsOwnUpdater(process.Path));
    }

    private TrackedProcess? RecentCandidate()
    {
        var cutoff = DateTimeOffset.Now.AddMinutes(-2);
        TrackedProcess? found = null;
        foreach (var process in _processes.Values)
        {
            if (process.Pid == Environment.ProcessId || process.FirstSeen < cutoff || process.Path.Length == 0)
                continue;
            if (ProgramTrust.IsSelf(process.Path, AppContext.BaseDirectory) || IsOwnUpdater(process.Path))
                continue; // Serve and Protect's own tray, service and updater.
            ProcessInspector.EnsureIdentity(process);
            if (ActivityPolicy.IsWindowsComponent(IdentityOf(process)) && !LolBins.IsLolBin(process.Path))
                continue;
            if (RansomwareDetector.IsProtectedFromTermination(process.Path))
                continue;
            if (DefenderComponents.IsDefenderProgram(process.Path))
                continue; // Defender and Windows Security are never the creator of a change.
            if (found is not null)
                return found;
            found = process;
        }

        return found;
    }

    private void EnsureSession(TrackedProcess process)
    {
        if (DefenderComponents.IsDefenderProgram(process.Path))
            return;
        if (_session is null)
            StartSession(process.Pid, process.Path, process.Publisher, "Flagged by a guard.", ReadInstallBaseline());
        _snapshots.RequestFor(process.Pid, process.ParentPid, process.Path);
    }

    private sealed record InstallBaseline(List<SnapshotItem> Services, List<SnapshotItem> Uninstall, HashSet<string> Tasks, Dictionary<string, string> Run);

    private InstallBaseline ReadInstallBaseline() =>
        new(RegistryGuard.ReadServices(), RegistryGuard.ReadUninstall(), QueryTasks(), RegistryGuard.ReadRunValues());

    private void StartSession(int pid, string path, string? publisher, string trigger, InstallBaseline baseline)
    {
        if (DefenderComponents.IsDefenderProgram(path))
        {
            Log.Info("No install session for " + path + ": it is Defender, which removes malware and is not an install.");
            return;
        }

        var document = new InstallJournalDocument
        {
            Id = DateTime.Now.ToString("yyyyMMdd-HHmmss") + "-" + pid,
            StartedAt = DateTimeOffset.Now,
            ProcessId = pid,
            ProcessPath = path,
            Publisher = publisher,
            Trigger = trigger,
            Notes = { "User-mode journal. A kernel driver would see writes that this log misses." },
        };
        _session = new InstallSession(document, baseline.Services, baseline.Uninstall, baseline.Tasks, baseline.Run);
        _sessionPids.Clear();
        _sessionPids[pid] = 0;
        _lastSessionFileEvent = DateTimeOffset.Now;
        Log.Info("Install session " + document.Id + " started for " + path + ". " + trigger);
        SaveJournal(document);
    }

    /// <summary>Called on the snapshot worker once a snapshot exists (or was reused) for a program that just started.</summary>
    private void OnSnapshotReady(InstallSnapshotManager.SnapshotReady ready)
    {
        if (_disposed)
            return;
        var baseline = _session is null ? ReadInstallBaseline() : null;
        lock (_gate)
        {
            if (_session is null)
                StartSession(ready.Pid, ready.Path, ready.Publisher, ready.Decision.Reason, baseline ?? ReadInstallBaseline());
            var document = _session!.Document;
            _sessionPids[ready.Pid] = 0;
            if (ready.Pid != document.ProcessId && !document.OtherPrograms.Contains(ready.Path, StringComparer.OrdinalIgnoreCase))
                document.OtherPrograms.Add(ready.Path);
            foreach (var snapshot in ready.Snapshots)
            {
                if (!document.Snapshots.Any(item => item.ShadowId.Equals(snapshot.ShadowId, StringComparison.OrdinalIgnoreCase)))
                    document.Snapshots.Add(snapshot);
            }

            foreach (var problem in ready.Problems)
                document.Notes.Add(problem);
            SaveJournal(document);
        }
    }

    private void TrackSessionChild(int pid, int parentPid)
    {
        if (_sessionPids.ContainsKey(parentPid))
            _sessionPids[pid] = 0;
    }

    private void RecordInstallFile(PendingFile pending, TrackedProcess? writer)
    {
        if (_session is null)
            return;

        _lastSessionFileEvent = DateTimeOffset.Now;
        var files = _session.Document.Files;
        if (files.Count >= 20000)
        {
            if (files.Count == 20000)
                _session.Document.Notes.Add("More than 20,000 file changes; later ones were not recorded.");
            return;
        }

        files.Add(new FileChangeRecord
        {
            Kind = pending.Kind.ToString(),
            Path = pending.Path,
            OldPath = pending.OldPath,
            ObservedAt = DateTimeOffset.Now,
            ProcessPath = writer?.Path,
        });
    }

    private void SaveJournal(InstallJournalDocument document)
    {
        try
        {
            AppPaths.Ensure();
            var path = Path.Combine(AppPaths.Journals, document.Id + ".json");
            File.WriteAllText(path, JsonSerializer.Serialize(document, new JsonSerializerOptions { WriteIndented = true }));
            _lastJournalSave = DateTimeOffset.Now;
        }
        catch (Exception ex)
        {
            Log.Error("Install journal could not be saved. " + ex.Message);
        }
    }

    /// <summary>The running install, or one that ended in the last 15 minutes.</summary>
    private string? CurrentOrRecentSessionId()
    {
        if (_session is not null)
            return _session.Document.Id;
        return _lastSessionId is not null && DateTimeOffset.Now - _lastSessionEndedAt < TimeSpan.FromMinutes(15) ? _lastSessionId : null;
    }

    private void OfferUndo(string title, string? details = null)
    {
        var id = CurrentOrRecentSessionId();
        if (id is null)
            return;
        if (_session is not null)
            SaveJournal(_session.Document);
        Log.Info(title + " during install " + id + ". Offering Undo this install.");
        try
        {
            // Written down first, so closing the window (or a restart) never loses the question.
            RaiseUndoOffer(id, title, details);
            _ui.OfferUndo(id, title);
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }
    }

    private void FinishInstallSessionIfDone()
    {
        if (_session is null)
            return;
        var document = _session.Document;
        var alive = _sessionPids.Keys.Any(pid => _processes.ContainsKey(pid));
        var quiet = DateTimeOffset.Now - _lastSessionFileEvent > TimeSpan.FromSeconds(30);
        var ended = (!alive && quiet) || DateTimeOffset.Now - document.StartedAt > TimeSpan.FromMinutes(60);
        if (!ended)
        {
            if (DateTimeOffset.Now - _lastJournalSave > TimeSpan.FromSeconds(30))
                SaveJournal(document);
            return;
        }

        document.EndedAt = DateTimeOffset.Now;
        document.RunEntriesAdded = Except(_session.BaselineRun, _session.LatestRun ?? RegistryGuard.ReadRunValues());
        document.ServicesAdded = RegistryGuard.ReadServices().Where(item => _session.BaselineServices.All(existing => !existing.ValueName!.Equals(item.ValueName, StringComparison.OrdinalIgnoreCase))).ToList();
        document.UninstallEntriesAdded = RegistryGuard.ReadUninstall().Where(item => _session.BaselineUninstall.All(existing => !existing.ValueName!.Equals(item.ValueName, StringComparison.OrdinalIgnoreCase))).ToList();
        var tasks = QueryTasks();
        document.TasksAdded = tasks.Where(task => !_session.BaselineTasks.Contains(task)).ToList();
        var path = Path.Combine(AppPaths.Journals, document.Id + ".json");
        var changedSomething = document.Files.Count > 0 || document.RunEntriesAdded.Count > 0 || document.ServicesAdded.Count > 0
            || document.TasksAdded.Count > 0 || document.UninstallEntriesAdded.Count > 0;
        if (changedSomething)
        {
            SaveJournal(document);
            Log.Info("Install journal saved " + path + ": " + document.Files.Count + " file events, " + document.Snapshots.Count + " snapshots.");
            _lastSessionId = document.Id;
            _lastSessionEndedAt = DateTimeOffset.Now;
        }
        else
        {
            try
            {
                if (File.Exists(path))
                    File.Delete(path);
            }
            catch (Exception ex)
            {
                Log.Error(ex.Message);
            }

            Log.Info("Install session " + document.Id + " for " + document.ProcessPath + " changed nothing, so its journal and snapshot were dropped.");
            var snapshots = document.Snapshots.ToList();
            _ = Task.Run(() => _snapshots.ReleaseUnused(snapshots));
        }

        _sessionPids.Clear();
        _session = null;
    }

    private static List<SnapshotItem> Except(Dictionary<string, string> before, Dictionary<string, string> after)
    {
        var added = new List<SnapshotItem>();
        foreach (var (id, data) in after)
        {
            if (before.ContainsKey(id))
                continue;
            var name = id.Split('|').LastOrDefault() ?? id;
            added.Add(new SnapshotItem { Key = id, ValueName = name, Data = data });
        }

        return added;
    }

    private void StartWatchers()
    {
        WatchHosts();
        StartJournalWatchers();
        foreach (var folder in WatchFolders())
        {
            if (IsUserContent(folder))
                _contentRoots.Add(folder);
            try
            {
                var watcher = new FileSystemWatcher(folder)
                {
                    IncludeSubdirectories = true,
                    EnableRaisingEvents = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime,
                    InternalBufferSize = 64 * 1024,
                };
                watcher.Created += (_, e) => _files.Enqueue(new PendingFile(FileChangeKind.Created, e.FullPath, null));
                watcher.Changed += (_, e) => _files.Enqueue(new PendingFile(FileChangeKind.Changed, e.FullPath, null));
                watcher.Deleted += (_, e) => _files.Enqueue(new PendingFile(FileChangeKind.Deleted, e.FullPath, null));
                watcher.Renamed += (_, e) => _files.Enqueue(new PendingFile(FileChangeKind.Renamed, e.FullPath, e.OldFullPath));
                watcher.Error += (_, e) => Log.Error("A file watcher overflowed, so some file events were missed. " + e.GetException().Message);
                _watchers.Add(watcher);
            }
            catch (Exception ex)
            {
                Log.Error("Could not watch " + folder + ". " + ex.Message);
            }
        }
    }

    /// <summary>
    /// Installers also drop programs under ProgramData and AppData. Those folders are busy, so only
    /// program-like files are recorded, and only into the install journal (no prompts).
    /// </summary>
    private void StartJournalWatchers()
    {
        foreach (var special in new[] { Environment.SpecialFolder.CommonApplicationData, Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolder.ApplicationData })
        {
            var folder = UserScope.Folder(special);
            if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder))
                continue;
            try
            {
                var watcher = new FileSystemWatcher(folder)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    InternalBufferSize = 64 * 1024,
                };
                watcher.Created += (_, e) => EnqueueJournal(FileChangeKind.Created, e.FullPath, null);
                watcher.Changed += (_, e) => EnqueueJournal(FileChangeKind.Changed, e.FullPath, null);
                watcher.Deleted += (_, e) => EnqueueJournal(FileChangeKind.Deleted, e.FullPath, null);
                watcher.Renamed += (_, e) => EnqueueJournal(FileChangeKind.Renamed, e.FullPath, e.OldFullPath);
                watcher.Error += (_, e) => Log.Error("An install-journal watcher overflowed. " + e.GetException().Message);
                watcher.EnableRaisingEvents = true;
                _watchers.Add(watcher);
            }
            catch (Exception ex)
            {
                Log.Error("Could not watch " + folder + " for installs. " + ex.Message);
            }
        }
    }

    private void EnqueueJournal(FileChangeKind kind, string path, string? oldPath)
    {
        if (_session is null || !JournalWatchRule.Record(path))
            return;
        _files.Enqueue(new PendingFile(kind, path, oldPath, JournalOnly: true));
    }

    private void WatchHosts()
    {
        var directory = Path.GetDirectoryName(AppPaths.HostsFile);
        if (directory is null || !Directory.Exists(directory))
            return;

        var watcher = new FileSystemWatcher(directory, "hosts")
        {
            NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.FileName,
            EnableRaisingEvents = true,
        };
        watcher.Changed += (_, _) => OnHostsChanged();
        watcher.Created += (_, _) => OnHostsChanged();
        _watchers.Add(watcher);
    }

    private void OnHostsChanged()
    {
        try
        {
            if (!File.Exists(AppPaths.HostsFile) || !File.Exists(AppPaths.HostsBaseline))
                return;
            if (Hash(AppPaths.HostsFile) == Hash(AppPaths.HostsBaseline))
                return;

            var writer = AttributeWriter(AppPaths.HostsFile);
            var foreground = Foreground();
            var actor = HostsDnsGuard.ClassifyWriter(
                writer?.Path ?? foreground?.Path,
                writer?.CommandLine,
                isForeground: foreground is not null && writer is not null && foreground.Pid == writer.Pid,
                launchedByInteractiveUser: ParentIsInteractive(writer ?? foreground));
            var decision = HostsDnsGuard.DecideHosts(actor);
            if (decision == HostsDnsDecision.Accept)
                return;

            if (decision == HostsDnsDecision.PromptUser)
            {
                var details = "The hosts file changed.\r\nWriter: " + (writer?.Path ?? "unknown") + "\r\n\r\nDid you edit it yourself?";
                var mine = YesNo("Hosts file change", details);
                if (mine)
                {
                    File.Copy(AppPaths.HostsFile, AppPaths.HostsBaseline, true);
                    Log.Info("Hosts baseline updated after the user confirmed the edit.");
                    return;
                }
            }

            File.SetAttributes(AppPaths.HostsFile, FileAttributes.Normal);
            File.Copy(AppPaths.HostsBaseline, AppPaths.HostsFile, true);
            Log.Info("Hosts file restored from the saved copy.");
            Alert("Hosts file restored", "A program changed the hosts file. It was restored. Windows Settings does not edit this file; a person using an editor is asked first.");
            Notify("Hosts file restored", "The hosts file was changed by a program and has been restored from the saved copy.");
        }
        catch (Exception ex)
        {
            Log.Error("Hosts protection failed. " + ex.Message);
        }
    }

    /// <summary>Tells the tray which programs' keyboard input to swallow while a block is active.</summary>
    private void PublishBlocked()
    {
        var current = _blockedPids.OrderBy(pid => pid).ToArray();
        if (current.SequenceEqual(_lastBlockedSent))
            return;
        _lastBlockedSent = current;
        try
        {
            _ui.SetBlockedPids(current);
        }
        catch (Exception ex)
        {
            Log.Error("Could not update the keyboard block list. " + ex.Message);
        }
    }

    /// <summary>Serve and Protect's own windows (tray, prompts) are never treated as a fake sign-in.</summary>
    private static bool IsOwnProcess(TrackedProcess process) =>
        process.Pid == Environment.ProcessId
        || (process.Path.Length > 0 && WinPath.IsUnder(process.Path, AppContext.BaseDirectory))
        || IsOwnUpdater(process.Path);

    internal static bool IsOwnUpdater(string? path) =>
        UpdateGuard.IsOwnUpdater(path, BackgroundUpdater.LoadInProgress(), DateTimeOffset.Now, AppPaths.UpdatesDir);

    private void RememberBlock(int pid, bool blocked)
    {
        if (blocked)
            _blockedPids.Add(pid);
        else
            _blockedPids.Remove(pid);
        PublishBlocked();
    }

    /// <summary>
    /// Programs that write many large, random-looking files as part of their normal work: the games and tools on the Programs
    /// list, Windows components and well-known publishers, and signed developer tools (compilers, git, runtimes).
    /// </summary>
    private bool IsTrustedBulkWriter(TrackedProcess? writer)
    {
        if (writer is null || writer.Path.Length == 0)
            return false;
        if (_config.CheckedExecutables.Any(path => WinPath.SamePath(path, writer.Path)))
            return true;
        ProcessInspector.EnsureIdentity(writer);
        if (RansomwareDetector.IsKnownDevTool(writer.Path, writer.SignatureValid))
            return true;
        return ActivityPolicy.Decide(IdentityOf(writer), SensitiveAction.InstallerFileDrop) == ActivityDecision.Allow;
    }

    private TrackedProcess? AttributeWriter(string path)
    {
        if (path.Length == 0 || !File.Exists(path))
            return null;

        TrackedProcess? fallback = null;
        foreach (var pid in ProcessInspector.ProcessesLocking(path))
        {
            if (pid == Environment.ProcessId || !_processes.TryGetValue(pid, out var process))
                continue;
            var name = WinPath.FileName(process.Path);
            if (name is "msmpeng.exe" or "searchindexer.exe" or "explorer.exe")
            {
                fallback ??= process;
                continue;
            }

            return process;
        }

        return fallback;
    }

    private TrackedProcess? Foreground()
    {
        int pid;
        try
        {
            pid = _ui.ForegroundPid;
        }
        catch
        {
            return null;
        }

        return pid > 0 && _processes.TryGetValue(pid, out var process) ? process : null;
    }

    private TrackedProcess? ParentOf(TrackedProcess process) =>
        _processes.TryGetValue(process.ParentPid, out var parent) ? parent : null;

    private string? ParentPath(TrackedProcess process) => ParentOf(process)?.Path;

    private static bool ParentIsInteractive(TrackedProcess? process)
    {
        var parent = process is null ? "" : WinPath.FileName(process.Path);
        return parent is "explorer.exe" or "windowsterminal.exe" or "wt.exe" or "cmd.exe" or "powershell.exe" or "pwsh.exe";
    }


    private void Publish(string defender, string pause, string? mail)
    {
        _status = new GuardStatus
        {
            Defender = defender,
            Pause = pause,
            Mail = mail ?? (_config.Provider + " via " + AlertMailDefaults.Host(_config.Provider, _config.OutlookSmtp) + " to " + _config.AlertEmail),
        };
        PublishPauseState();
    }

    public PauseStateBody BuildPauseState()
    {
        var programs = _pausePrograms.Where(path => !string.IsNullOrWhiteSpace(path)).ToList();
        var defenderPaused = ProtectionRunning && (_paused || _config.OwnDefenderExclusions.Count > 0);
        return new PauseStateBody(ProtectionRunning, defenderPaused, programs);
    }

    private void PublishPauseState()
    {
        var state = BuildPauseState();
        var previous = _lastPauseState;
        if (previous is not null
            && previous.ProtectionRunning == state.ProtectionRunning
            && previous.DefenderPaused == state.DefenderPaused
            && ProgramListEquals(previous.Programs, state.Programs))
            return;
        _lastPauseState = state;
        try
        {
            _ui.PauseStateChanged(state);
        }
        catch (Exception ex)
        {
            Log.Error("Could not update the tray icon. " + ex.Message);
        }
    }

    private static bool ProgramListEquals(List<string>? left, List<string>? right)
    {
        if (ReferenceEquals(left, right))
            return true;
        if (left is null || right is null || left.Count != right.Count)
            return false;
        for (var i = 0; i < left.Count; i++)
        {
            if (!string.Equals(left[i], right[i], StringComparison.OrdinalIgnoreCase))
                return false;
        }
        return true;
    }

    private void Notify(string title, string body)
    {
        try
        {
            _ui.Notify(title, body);
        }
        catch (Exception ex)
        {
            Log.Error("Could not show an alert. " + ex.Message);
        }
    }

    /// <summary>Every AI decision goes to the guard journal and event list; a block also emails and shows a notice.</summary>
    private void RecordAiDecision(AiDecisionRecord record)
    {
        var text = record.Summary + ". " + (record.Reason.Length > 0 ? record.Reason : record.Error ?? "") + " (" + record.Provider + (record.Model is null ? "" : " " + record.Model) + ")";
        if (Enum.TryParse<GuardKind>(record.GuardKind, out var kind))
            _monitor.RecordEvent(kind, "AI: " + record.Title, text);
        else
            GuardJournal.Write(GuardKind.StartupEntries, "AI decision on " + record.Title + ": " + text);
        if (record.Outcome == AutoVetOutcome.Block)
        {
            var body = record.Title + "\r\n" + (record.Path ?? record.ItemKey ?? "") + "\r\n\r\nThe AI (" + record.Provider + ") decided to block it: " + record.Reason
                + "\r\nConfidence: " + record.Confidence.ToString("0.00") + "\r\nIt stays blocked. Open \"AI decisions\" in Serve and Protect to restore it if this is wrong.";
            Alert("AI blocked " + record.Title, body, aiBlocked: true);
            Balloon("AI blocked " + record.Title, record.Reason);
        }
        else if (record.Outcome == AutoVetOutcome.Trust)
        {
            Balloon("AI allowed " + record.Title, record.Reason);
        }
    }

    private bool YesNo(string title, string details)
    {
        // Same durable record as a block question: a locked PC or a closed window must not drop it.
        var review = BeginReview(new PromptRequest(title, details, false));
        try
        {
            var answer = _ui.YesNo(title, details);
            if (!answer.Answered)
            {
                MissReview(review, answer.Reason);
                return false;
            }

            FinishReview(review, answer.Yes ? PromptChoice.AllowOnce : PromptChoice.Block);
            return answer.Yes;
        }
        catch (Exception ex)
        {
            Log.Error("Could not ask a question. " + ex.Message);
            MissReview(review, ex.Message);
            return IpcPolicy.SafeYesNoDefault;
        }
    }

    private void Alert(string subject, string body, bool malwareDetection = false, bool aiBlocked = false)
    {
        if (!AlertEmailPolicy.ShouldSend(SetupIniStore.Load().EmailOnlyOnMalware, malwareDetection, aiBlocked))
            return;
        if (!_rateLimit.AllowNotice("mail|" + subject))
            return;
        AlertSender.SendInBackground(_config, ProductText.Name + ": " + subject, body);
    }

    private void MaybeScanDefenderThreats()
    {
        if (_disposed || DateTimeOffset.Now < _nextThreatScan)
            return;
        _nextThreatScan = DateTimeOffset.Now.AddSeconds(20);

        IReadOnlyList<DefenderEvent> events;
        try
        {
            events = AsrRules.ParseEvents(WindowsCommand.PowerShell(DefenderThreatEvents.EventScript(30)).StdOut);
        }
        catch (Exception ex)
        {
            Log.Error("Defender malware events could not be read. " + ex.Message);
            return;
        }

        var detections = events
            .Where(item => DefenderThreatEvents.IsDetection(item.EventId))
            .OrderBy(item => item.Time)
            .ToList();
        if (_threatBaseline is null)
        {
            _threatBaseline = detections.Count == 0
                ? DateTimeOffset.Now
                : detections[^1].Time;
            return;
        }

        foreach (var ev in detections.Where(item => item.Time > _threatBaseline.Value))
        {
            var subject = DefenderThreatEvents.Subject(ev);
            var body = DefenderThreatEvents.Body(ev);
            Log.Info(subject + ". " + body.Replace("\r\n", " ", StringComparison.Ordinal));
            Balloon(subject, body);
            Alert(subject, body, malwareDetection: true);
            // Only an install that actually wrote the flagged file is asked about. Defender removing a download is not an install.
            var threatPath = ThreatPathOf(body);
            lock (_gate)
            {
                if (threatPath is not null && InstallTouched(threatPath))
                    OfferUndo(subject, body);
                else
                    Log.Info("No Undo question for " + (threatPath ?? "that detection") + ": no install was changing that file. It is listed in Quarantine.");
            }

            if (ev.Time > _threatBaseline.Value)
                _threatBaseline = ev.Time;
        }
    }

    private bool IsUserContent(string path)
    {
        if (path.Length == 0)
            return false;
        return _contentRoots.Any(root => WinPath.IsUnder(path, root));
    }

    private static IEnumerable<string> WatchFolders()
    {
        foreach (var special in new[]
        {
            Environment.SpecialFolder.MyDocuments,
            Environment.SpecialFolder.Desktop,
            Environment.SpecialFolder.MyPictures,
            Environment.SpecialFolder.MyVideos,
            Environment.SpecialFolder.MyMusic,
            Environment.SpecialFolder.ProgramFiles,
            Environment.SpecialFolder.ProgramFilesX86,
            Environment.SpecialFolder.Startup,
            Environment.SpecialFolder.CommonStartup,
        })
        {
            var path = UserScope.Folder(special);
            if (!string.IsNullOrWhiteSpace(path) && Directory.Exists(path))
                yield return path;
        }

        var downloads = UserScope.DownloadsFolder();
        if (Directory.Exists(downloads))
            yield return downloads;
    }

    private void EnsureCanaries()
    {
        foreach (var folder in WatchFolders().Where(IsLikelyUserFolder))
        {
            _contentRoots.Add(folder);
            var path = Path.Combine(folder, "$sap-canary-do-not-delete.txt");
            try
            {
                if (!File.Exists(path))
                    File.WriteAllText(path, "Serve and Protect canary. A change to this file is treated as suspected encryption.\r\n");
                File.SetAttributes(path, FileAttributes.Hidden | FileAttributes.ReadOnly);
            }
            catch (Exception ex)
            {
                if (ShouldLogCanaryDenial(folder))
                    Log.Error("Could not create a canary in " + folder + ". " + ex.Message);
            }
        }
    }

    private static bool IsLikelyUserFolder(string path) =>
        !WinPath.IsUnder(path, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles))
        && !WinPath.IsUnder(path, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));

    private async Task AllowOwnExecutableAsync()
    {
        foreach (var exe in OwnExecutables())
        {
            _selfChanges.Note(nameof(GuardKind.DefenderSettings), "EnableControlledFolderAccess");
            await _defender.AllowApplicationAsync(exe);
            if (!_config.ControlledFolderAllowedByUser.Contains(exe, StringComparer.OrdinalIgnoreCase))
            {
                _config.ControlledFolderAllowedByUser.Add(exe);
                _config.Save();
            }
        }
    }

    /// <summary>The tray program and the service program in this folder.</summary>
    public static IEnumerable<string> OwnExecutables()
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var exe in new[] { Environment.ProcessPath, Path.Combine(AppContext.BaseDirectory, ServiceSetup.TrayExe), Path.Combine(AppContext.BaseDirectory, ServiceSetup.ServiceExe) })
        {
            if (!string.IsNullOrWhiteSpace(exe) && File.Exists(exe) && seen.Add(Path.GetFullPath(exe)))
                yield return Path.GetFullPath(exe);
        }
    }

    private static bool ShouldLogCanaryDenial(string folder)
    {
        try
        {
            AppPaths.Ensure();
            var recorded = File.Exists(AppPaths.CanaryDeniedFile)
                ? File.ReadAllLines(AppPaths.CanaryDeniedFile)
                : Array.Empty<string>();
            if (recorded.Any(line => line.Equals(folder, StringComparison.OrdinalIgnoreCase)))
                return false;
            File.AppendAllText(AppPaths.CanaryDeniedFile, folder + Environment.NewLine);
            return true;
        }
        catch
        {
            return true;
        }
    }

    private static void EnsureHostsBaseline()
    {
        if (!File.Exists(AppPaths.HostsBaseline) && File.Exists(AppPaths.HostsFile))
            File.Copy(AppPaths.HostsFile, AppPaths.HostsBaseline, false);
    }

    private void EnsureDnsBaseline()
    {
        if (_config.DnsBaselines.Count > 0 && _config.DnsBaselineVersion >= DnsGuardPolicy.BaselineVersion)
            return;

        // Older baselines stored the effective DNS of every adapter, including VPN and Hyper-V
        // adapters and servers handed out by DHCP. Rebuild from the configured settings instead.
        _config.DnsBaselines = ReadDns();
        _config.DnsBaselineVersion = DnsGuardPolicy.BaselineVersion;
        _config.Save();
    }

    /// <summary>Configured IPv4 DNS of physical adapters that are up. DHCP-provided servers count as automatic.</summary>
    private static List<DnsNicBaseline> ReadDns()
    {
        var list = new List<DnsNicBaseline>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up
                || nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel
                || DnsGuardPolicy.IsVirtualAdapter(nic.Name, nic.Description))
            {
                continue;
            }

            string? nameServer = null;
            try
            {
                using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\" + nic.Id);
                nameServer = key?.GetValue("NameServer") as string;
            }
            catch (Exception ex)
            {
                Log.Error("DNS settings for " + nic.Name + " could not be read. " + ex.Message);
                continue;
            }

            var addresses = DnsGuardPolicy.ParseNameServer(nameServer)
                .Where(item => System.Net.IPAddress.TryParse(item, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                .ToList();
            list.Add(new DnsNicBaseline
            {
                InterfaceName = nic.Name,
                Dhcp = addresses.Count == 0,
                Addresses = addresses,
            });
        }

        return list;
    }

    private void RevertDns(IReadOnlyList<DnsAdapterState> targets)
    {
        foreach (var nic in targets)
        {
            _dnsRevertedAt[nic.InterfaceName] = DateTimeOffset.Now;
            if (!DnsRestoreCommands.IsSafeInterfaceName(nic.InterfaceName))
                continue;
            foreach (var command in DnsRestoreCommands.BuildNetsh(nic.InterfaceName, nic.Dhcp, nic.Addresses))
            {
                var result = WindowsCommand.Run("netsh", command);
                Log.Info("netsh DNS restore for " + nic.InterfaceName + " exited " + result.Code + " " + result.StdErr);
                if (result.Code != 0)
                    break;
            }
        }
    }

    private void MaybeScanTasks()
    {
        if (_disposed || DateTimeOffset.Now < _nextTaskScan)
            return;
        _nextTaskScan = DateTimeOffset.Now.AddSeconds(20);

        IReadOnlyList<ScheduledTaskInfo> tasks;
        try
        {
            tasks = ScheduledTaskQuery.Read();
        }
        catch (Exception ex)
        {
            Log.Error("Scheduled tasks could not be read. " + ex.Message);
            return;
        }

        var ui = new List<Action>();
        TrackedProcess? creator;
        lock (_gate)
            creator = RecentCandidate();
        var trusted = creator is not null && IdentityOf(creator).UserTrusted;
        var windows = creator is not null && ActivityPolicy.IsWindowsComponent(IdentityOf(creator));

        if (_taskFingerprints is null)
        {
            _taskFingerprints = tasks.ToDictionaryFirst(task => task.Name, ScheduledTaskGuard.Fingerprint, StringComparer.OrdinalIgnoreCase);
            var suspicious = tasks.Where(task => ScheduledTaskGuard.Classify(task) != ScheduledTaskSuspicion.None).ToList();
            if (suspicious.Count > 0)
            {
                var body = "These scheduled tasks were already present when Serve and Protect started. They were not deleted.\r\nA new task can be created before this check sees it. The check then disables it and asks you.\r\n\r\n"
                    + string.Join("\r\n\r\n", suspicious.Select(DescribeTask));
                ui.Add(() => Notify("Suspicious scheduled tasks", body));
            }
        }
        else
        {
            foreach (var change in ScheduledTaskGuard.Diff(_taskFingerprints, tasks))
            {
                if (_tasksPending.Contains(change.Task.Name))
                    continue;
                if (ScheduledTaskGuard.Decide(change.Task, trusted, windows) == TaskWatchDecision.Allow)
                {
                    _taskFingerprints[change.Task.Name] = ScheduledTaskGuard.Fingerprint(change.Task);
                    continue;
                }

                _tasksPending.Add(change.Task.Name);
                try
                {
                    ScheduledTaskQuery.SetEnabled(change.Task.Name, false);
                }
                catch (Exception ex)
                {
                    Log.Error("Could not disable " + change.Task.Name + ". " + ex.Message);
                }

                var captured = change;
                var process = creator;
                ui.Add(() => ResolveTask(captured, process));
            }

            var names = tasks.Select(task => task.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var name in _taskFingerprints.Keys.Where(name => !names.Contains(name) && !_tasksPending.Contains(name)).ToArray())
                _taskFingerprints.Remove(name);
        }

        foreach (var action in ui)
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
    }

    private void ResolveTask(ScheduledTaskChange change, TrackedProcess? creator)
    {
        var details = DescribeTask(change.Task)
            + "\r\n\r\n" + (change.IsNew ? "This task was added." : "This task changed.")
            + "\r\nServe and Protect cannot stop Task Scheduler from writing the task before this check sees it. The task is disabled while you decide. Allow turns it back on. Block deletes it when that is safe.";
        if (creator is not null)
            details = Describe(creator) + "\r\n\r\n" + details;
        var offerTrust = creator is not null && ActivityPolicy.CanRememberTrust(IdentityOf(creator));
        var taskTitle = change.IsNew ? "Scheduled task added" : "Scheduled task changed";
        var facts = creator is not null
            ? FactsFor(creator, VetCategory.ScheduledTask, taskTitle + ": " + change.Task.Name, details) with { ItemKey = change.Task.Name }
            : new VetFacts(VetCategory.ScheduledTask, taskTitle + ": " + change.Task.Name, details, change.Task.Action, ItemKey: change.Task.Name);
        var choice = Ask(new PromptRequest(taskTitle, details, offerTrust, Vet: facts));
        _tasksPending.Remove(change.Task.Name);
        if (choice == PromptChoice.Block)
        {
            // A missed question leaves the task disabled so Allow can turn it back on. An explicit Block still deletes it.
            if (HeldReviewNeedsAttention(change.Task.Name))
            {
                var disabled = change.Task with { Enabled = false };
                if (_taskFingerprints is not null)
                    _taskFingerprints[change.Task.Name] = ScheduledTaskGuard.Fingerprint(disabled);
                Log.Info("Left " + change.Task.Name + " disabled until you review it.");
            }
            else if (ScheduledTaskGuard.IsSafeToDelete(change.Task.Name))
            {
                ScheduledTaskQuery.Delete(change.Task.Name);
                _taskFingerprints?.Remove(change.Task.Name);
            }
            else
            {
                Log.Info("Left " + change.Task.Name + " disabled because deleting it is not safe.");
                _taskFingerprints?.Remove(change.Task.Name);
            }
        }
        else
        {
            if (change.Task.Enabled)
                ScheduledTaskQuery.SetEnabled(change.Task.Name, true);
            if (_taskFingerprints is not null)
                _taskFingerprints[change.Task.Name] = ScheduledTaskGuard.Fingerprint(change.Task);
            if (choice == PromptChoice.Trust && creator is not null)
                RememberTrust(creator);
        }
    }

    private static string DescribeTask(ScheduledTaskInfo task) =>
        "Task: " + task.Name
        + "\r\nRuns: " + (task.Action ?? "not recorded")
        + "\r\nAuthor: " + (task.Author ?? "not recorded")
        + "\r\nState: " + (task.Enabled ? "Enabled" : "Disabled")
        + "\r\n" + ScheduledTaskGuard.Explain(ScheduledTaskGuard.Classify(task));

    private static HashSet<string> QueryTasks()
    {
        var result = WindowsCommand.Run("schtasks.exe", new[] { "/Query", "/FO", "LIST" });
        var tasks = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in result.StdOut.Split('\n'))
        {
            var trimmed = line.Trim();
            if (trimmed.StartsWith("TaskName:", StringComparison.OrdinalIgnoreCase))
                tasks.Add(trimmed["TaskName:".Length..].Trim());
        }

        return tasks;
    }

    private static string Describe(TrackedProcess process)
    {
        ProcessInspector.EnsureIdentity(process);
        if (process.Path.Length == 0)
            return "Program: Windows did not say which program this is (" + (process.Name.Length > 0 ? process.Name : "no name")
                + ", process id " + process.Pid + "), so its publisher and hash cannot be read.";
        return "Program: " + process.Path
            + "\r\nPublisher: " + (process.SignatureValid ? process.Publisher ?? "signed, name unavailable" : "not signed or signature not valid")
            + "\r\nDownload source: " + (process.MotwUrl ?? "not recorded by Windows")
            + "\r\nSHA-256: " + (process.Sha256 ?? "unavailable");
    }

    private static bool IsPayload(string path)
    {
        var file = WinPath.FileName(path);
        return file.EndsWith(".exe", StringComparison.Ordinal)
            || file.EndsWith(".dll", StringComparison.Ordinal)
            || file.EndsWith(".msi", StringComparison.Ordinal)
            || file.EndsWith(".bat", StringComparison.Ordinal)
            || file.EndsWith(".cmd", StringComparison.Ordinal)
            || file.EndsWith(".ps1", StringComparison.Ordinal)
            || file.EndsWith(".vbs", StringComparison.Ordinal)
            || file.EndsWith(".scr", StringComparison.Ordinal)
            || file.EndsWith(".com", StringComparison.Ordinal);
    }

    private static double? EntropyOf(string path)
    {
        try
        {
            var buffer = new byte[4096];
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var read = stream.Read(buffer, 0, buffer.Length);
            return read == 0 ? null : RansomwareDetector.ShannonEntropy(buffer.AsSpan(0, read));
        }
        catch
        {
            return null;
        }
    }

    private static string Hash(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    private sealed class InstallSession
    {
        public InstallSession(InstallJournalDocument document, List<SnapshotItem> services, List<SnapshotItem> uninstall, HashSet<string> tasks, Dictionary<string, string> run)
        {
            Document = document;
            BaselineServices = services;
            BaselineUninstall = uninstall;
            BaselineTasks = tasks;
            BaselineRun = run;
        }

        public InstallJournalDocument Document { get; }
        public List<SnapshotItem> BaselineServices { get; }
        public List<SnapshotItem> BaselineUninstall { get; }
        public HashSet<string> BaselineTasks { get; }
        public Dictionary<string, string> BaselineRun { get; }
        public Dictionary<string, string>? LatestRun { get; set; }
    }

    private readonly record struct PendingFile(FileChangeKind Kind, string Path, string? OldPath, bool JournalOnly = false);
}
