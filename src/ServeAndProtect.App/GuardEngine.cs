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
    public string Ransomware { get; init; } = ProductText.NotPerfect;
    public string Mail { get; init; } = "";
}

internal sealed record PromptRequest(string Title, string Details, bool OfferTrust);

internal enum PromptChoice
{
    Block,
    AllowOnce,
    Trust,
}

internal sealed class GuardEngine : IDisposable
{
    private readonly UserConfig _config;
    private readonly Control _ui;
    private readonly DefenderController _defender = new();
    private readonly PhishingGuard _phishing = PhishingGuard.LoadEmbedded();
    private readonly RansomwareDetector _ransomware = new();
    private readonly InputSwallowGate _swallow = new();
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
    private volatile int[] _blockedSnapshot = Array.Empty<int>();
    private Dictionary<string, string> _runSnapshot = new(StringComparer.OrdinalIgnoreCase);
    private System.Threading.Timer? _timer;
    private bool _paused;
    private bool _defenderAgrees = true;
    private DateTimeOffset _nextPauseAttempt = DateTimeOffset.MinValue;
    private DateTimeOffset _nextShadowPoll = DateTimeOffset.MinValue;
    private int _lastShadowCount = -1;
    private bool _blockedToolRecently;
    private DateTimeOffset _blockedToolUntil = DateTimeOffset.MinValue;
    private InstallSession? _session;
    private GuardStatus _status = new();
    private bool _disposed;
    private bool _dnsPromptOpen;
    private DateTimeOffset _nextTaskScan = DateTimeOffset.MinValue;
    private Dictionary<string, string>? _taskFingerprints;
    private readonly HashSet<string> _tasksPending = new(StringComparer.OrdinalIgnoreCase);

    public GuardEngine(UserConfig config, Control ui)
    {
        _config = config;
        _ui = ui;
        _api = new CredentialCheckServer(_phishing, url => Log.Info("Browser override for " + url));
    }

    public GuardStatus Status => _status;

    public void Start()
    {
        AppPaths.Ensure();
        EnsureCanaries();
        EnsureHostsBaseline();
        EnsureDnsBaseline();
        _runSnapshot = RegistryGuard.ReadRunValues();
        StartWatchers();
        _swallow.Install(ShouldSwallow);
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
        Log.Info(ProductText.Name + " is running. " + ProductText.AddsToDefender);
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
        _timer?.Dispose();
        foreach (var watcher in _watchers)
            watcher.Dispose();
        _api.Dispose();
        _swallow.Dispose();
        try
        {
            _defender.EnableRealtimeAsync().GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }
    }

    private async Task InitializeDefenderAsync()
    {
        try
        {
            if (_config.PreviousControlledFolderAccess is null)
            {
                _config.PreviousControlledFolderAccess = await _defender.ReadControlledFolderAccessAsync();
                _config.Save();
            }

            await _defender.EnableControlledFolderAccessAsync();
            var detail = await _defender.EnableRealtimeAsync();
            Publish(detail, "Real-time protection is on until a checked program is running.", null);
        }
        catch (Exception ex)
        {
            Log.Error(ex);
            Publish("Defender could not be configured. " + ex.Message, "Real-time protection was not changed.", null);
        }
    }

    private void Tick()
    {
        if (!Monitor.TryEnter(_gate))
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
            Monitor.Exit(_gate);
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

        MaybeScanTasks();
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
        }

        foreach (var pid in _processes.Keys.Where(pid => !seen.Contains(pid)).ToArray())
        {
            _processes.Remove(pid);
            _blockedPids.Remove(pid);
            _announcedPids.Remove(pid);
        }

        _blockedSnapshot = _blockedPids.ToArray();
    }

    private void ApplyDefenderPause()
    {
        var running = _processes.Values.Select(process => process.Path).Where(path => path.Length > 0);
        var wanted = DefenderPausePolicy.ShouldPauseRealtimeProtection(_config.CheckedExecutables, running);
        if (wanted == _paused && _defenderAgrees)
            return;
        if (DateTimeOffset.Now < _nextPauseAttempt)
            return;

        _nextPauseAttempt = DateTimeOffset.Now.AddSeconds(20);
        var runningChecked = _config.CheckedExecutables
            .Where(path => _processes.Values.Any(process => WinPath.SamePath(process.Path, path)))
            .ToArray();

        string detail;
        if (wanted)
        {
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
        }
        else
        {
            detail = _defender.EnableRealtimeAsync().GetAwaiter().GetResult();
            _paused = false;
            _defenderAgrees = detail.Contains("is on", StringComparison.OrdinalIgnoreCase);
            foreach (var path in _config.ControlledFolderAllowed.ToArray())
                _defender.RemoveAllowedApplicationAsync(path).GetAwaiter().GetResult();
            _config.ControlledFolderAllowed.Clear();
            _config.Save();
        }

        var pauseText = _paused
            ? "Real-time protection is paused because a checked program is running: " + string.Join(", ", runningChecked.Select(WinPath.FileName))
            : "Real-time protection is on. Mod downloads and installs are not exempt.";
        Publish(detail, pauseText, null);
        if (_defenderAgrees)
            _nextPauseAttempt = DateTimeOffset.MinValue;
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

                RegistryGuard.DeleteRunValue(id);
                Log.Info("Removed an unattributed startup entry " + id);
                ui.Add(() => Notify("Startup entry removed", id + " was added and the writer was not identified, so it was removed."));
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

            RegistryGuard.DeleteRunValue(id);
            if (!RansomwareDetector.IsProtectedFromTermination(candidate.Path))
                ProcessInspector.Suspend(candidate.Pid);
            var capturedId = id;
            var capturedData = data;
            var captured = candidate;
            ui.Add(() => ResolvePrompt(captured, "Startup entry", "It added a startup entry:\r\n" + capturedId + "\r\n" + capturedData, SensitiveAction.RegistryPersistence, () =>
            {
                RegistryGuard.RestoreRunValue(capturedId, capturedData);
                lock (_gate)
                    _acceptedRuns.Add(capturedId);
            }));
        }

        _runSnapshot = current;
        if (_session is not null)
            _session.LatestRun = current;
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

        if (!DnsChanged(current))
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
            _config.DnsBaselines = current;
            _config.Save();
            Log.Info("DNS change accepted from Windows Settings.");
            return;
        }

        if (decision == HostsDnsDecision.PromptUser)
        {
            if (_dnsPromptOpen)
                return;

            _dnsPromptOpen = true;
            var path = foreground?.Path ?? "an interactive program";
            var snapshot = current;
            ui.Add(() =>
            {
                var mine = YesNoGrok.Ask(
                    "DNS change",
                    "DNS settings changed while you were using " + path + ".\r\n\r\nWas this you?");
                lock (_gate)
                {
                    _dnsPromptOpen = false;
                    if (mine)
                    {
                        _config.DnsBaselines = snapshot;
                        _config.Save();
                        return;
                    }

                    RevertDns();
                }
            });
            return;
        }

        RevertDns();
        ui.Add(() => Notify("DNS restored", "DNS settings changed outside Windows Settings, so they were restored. A program and a person in Settings are told apart by which window is in front."));
        Alert("DNS restored", "A program changed DNS settings. They were restored from the saved baseline.");
    }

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

        var writer = AttributeWriter(pending.Path) ?? AttributeWriter(pending.OldPath ?? "");
        var processPath = writer?.Path ?? "";
        var pid = writer?.Pid ?? 0;
        double? entropy = null;
        if (pending.Kind == FileChangeKind.Changed && IsUserContent(pending.Path))
            entropy = EntropyOf(pending.Path);

        if (IsUserContent(pending.Path) || IsUserContent(pending.OldPath ?? ""))
        {
            var verdict = _ransomware.Observe(new FileObservation(pid, processPath, pending.Path, pending.OldPath, entropy, pending.Kind, DateTimeOffset.Now));
            if (verdict is not null)
            {
                Log.Info("Ransomware signal: " + verdict.Detail + " process " + processPath);
                if (verdict.TerminateProcess)
                    ProcessInspector.KillTree(verdict.ProcessId);
                var body = verdict.Detail + "\r\nProcess: " + (processPath.Length == 0 ? "not identified" : processPath)
                    + "\r\n" + ProductText.NotPerfect;
                ui.Add(() => Notify("Possible encryption stopped", body));
                Alert("Possible encryption stopped", body);
            }
        }

        if (_session is not null)
            RecordInstallFile(pending);

        if (writer is null || !IsPayload(pending.Path) || pending.Kind == FileChangeKind.Deleted)
            return;
        if (!_promptedPaths.Add(WinPath.Normalize(pending.Path)))
            return;
        if (WinPath.IsUnder(pending.Path, Path.GetDirectoryName(writer.Path) ?? ""))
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

    private void ScanWindows(List<Action> ui)
    {
        foreach (var window in EnumerateWindows())
        {
            if (window.Pid == Environment.ProcessId || !_processes.TryGetValue(window.Pid, out var process))
                continue;

            ProcessInspector.EnsureIdentity(process);
            var decision = MicrosoftSignInGuard.Evaluate(new WindowOwner(
                process.Path,
                process.Publisher,
                process.SignatureValid,
                window.Title,
                ParentPath(process),
                ParentOf(process)?.Publisher));

            if (decision.Kind == SignInWindowKind.FakePrompt && _announcedPids.Add(window.Pid))
            {
                if (!RansomwareDetector.IsProtectedFromTermination(process.Path))
                    ProcessInspector.Suspend(process.Pid);
                RememberBlock(window.Pid, true);
                var hwnd = window.Hwnd;
                var captured = process;
                ui.Add(() =>
                {
                    Notify("Fake Microsoft prompt blocked", decision.Reason + "\r\nWindow owner: " + captured.Path + "\r\nOpened by: " + (ParentPath(captured) ?? "unknown"));
                    var choice = Ask(new PromptRequest(
                        "Fake Microsoft sign-in",
                        Describe(captured) + "\r\n\r\n" + decision.Reason + "\r\nOpened by: " + (ParentPath(captured) ?? "unknown"),
                        ActivityPolicy.CanRememberTrust(IdentityOf(captured))));
                    if (choice == PromptChoice.Block)
                    {
                        NativeMethods.SendMessage(hwnd, NativeMethods.WmClose, IntPtr.Zero, IntPtr.Zero);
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
                if (decision.Kind == SignInWindowKind.BrowserWindow && IsForeground(window.Hwnd))
                {
                    var url = AddressBarReader.TryRead(window.Hwnd);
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

    private void ResolvePrompt(TrackedProcess process, string title, string change, SensitiveAction action, Action? undoAllow)
    {
        EnsureSession(process);
        var choice = Ask(new PromptRequest(title, Describe(process) + "\r\n\r\nWhat it changed:\r\n" + change, ActivityPolicy.CanRememberTrust(IdentityOf(process))));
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

    private PromptChoice Ask(PromptRequest request)
    {
        if (_ui.IsDisposed)
            return PromptChoice.Block;
        if (_ui.InvokeRequired)
            return (PromptChoice)_ui.Invoke(() => PromptForm.ShowPrompt(request));
        return PromptForm.ShowPrompt(request);
    }

    private void BlockProgram(TrackedProcess process)
    {
        if (process.Path.Length > 0)
        {
            var rule = "SAP-" + process.Pid + "-" + DateTime.UtcNow.ToString("HHmmss");
            var program = process.Path.Contains(' ', StringComparison.Ordinal)
                ? "program=\"" + process.Path + "\""
                : "program=" + process.Path;
            WindowsCommand.Run("netsh", new[] { "advfirewall", "firewall", "add", "rule", "name=" + rule, "dir=out", program, "action=block" });
            _config.FirewallRuleNames.Add(rule);
            _config.Save();
        }

        if (!RansomwareDetector.IsProtectedFromTermination(process.Path))
            ProcessInspector.KillTree(process.Pid);
        Alert("Program blocked", process.Path);
    }

    private void RememberTrust(TrackedProcess process)
    {
        ProcessInspector.EnsureIdentity(process);
        if (string.IsNullOrWhiteSpace(process.Sha256) || !ActivityPolicy.CanRememberTrust(IdentityOf(process)))
            return;

        _config.Trusted.RemoveAll(item => item.Sha256.Equals(process.Sha256, StringComparison.OrdinalIgnoreCase));
        _config.Trusted.Add(new TrustedProgramRecord
        {
            Sha256 = process.Sha256,
            Path = process.Path,
            Publisher = process.Publisher,
            DisplayName = WinPath.FileName(process.Path),
            TrustedAt = DateTimeOffset.Now,
        });
        _config.Save();
    }

    private ProcessIdentity IdentityOf(TrackedProcess process)
    {
        ProcessInspector.EnsureIdentity(process);
        return new ProcessIdentity(process.Path, process.Sha256, process.Publisher, process.SignatureValid, process.MotwUrl, _config.IsTrusted(process.Sha256));
    }

    private TrackedProcess? RecentCandidate()
    {
        var cutoff = DateTimeOffset.Now.AddMinutes(-2);
        TrackedProcess? found = null;
        foreach (var process in _processes.Values)
        {
            if (process.Pid == Environment.ProcessId || process.FirstSeen < cutoff || process.Path.Length == 0)
                continue;
            ProcessInspector.EnsureIdentity(process);
            if (ActivityPolicy.IsWindowsComponent(IdentityOf(process)) && !LolBins.IsLolBin(process.Path))
                continue;
            if (RansomwareDetector.IsProtectedFromTermination(process.Path))
                continue;
            if (found is not null)
                return found;
            found = process;
        }

        return found;
    }

    private void EnsureSession(TrackedProcess process)
    {
        if (_session is not null)
            return;

        var document = new InstallJournalDocument
        {
            Id = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + process.Pid,
            StartedAt = DateTimeOffset.Now,
            ProcessId = process.Pid,
            ProcessPath = process.Path,
            Publisher = process.Publisher,
            Notes = { "User-mode journal. A kernel driver would see writes that this log misses." },
        };
        _session = new InstallSession(document, RegistryGuard.ReadServices(), RegistryGuard.ReadUninstall(), QueryTasks(), RegistryGuard.ReadRunValues());
        BeginShadow(document);
    }

    private void BeginShadow(InstallJournalDocument document)
    {
        _ = Task.Run(() =>
        {
            try
            {
                var drive = Environment.SystemDirectory.Length > 0 ? Environment.SystemDirectory[0] : 'C';
                var result = WindowsCommand.PowerShell(ShadowPath.CreateScript(drive));
                var lines = result.StdOut.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                if (result.Code == 0 && lines.Length >= 2)
                {
                    document.ShadowDevice = lines[^1].Trim();
                    document.Notes.Add("Shadow copy " + lines[^2].Trim() + " device " + document.ShadowDevice);
                }
                else
                {
                    document.Notes.Add("No volume shadow was created, so original .exe and .dll files can only be restored if a copy was taken in time. " + result.StdErr.Trim());
                }

                var checkpoint = WindowsCommand.PowerShell("Checkpoint-Computer -Description 'Serve and Protect pre-install' -RestorePointType MODIFY_SETTINGS");
                document.RestorePointNote = checkpoint.Code == 0
                    ? "A System Restore point was requested."
                    : "System Restore did not create a point. Windows often limits this to one every 24 hours. " + checkpoint.StdErr.Trim();
            }
            catch (Exception ex)
            {
                document.Notes.Add("Pre-install backup failed. " + ex.Message);
            }
        });
    }

    private void RecordInstallFile(PendingFile pending)
    {
        if (_session is null)
            return;

        var record = new FileChangeRecord
        {
            Kind = pending.Kind.ToString(),
            Path = pending.Path,
            OldPath = pending.OldPath,
            ObservedAt = DateTimeOffset.Now,
        };
        if (pending.Kind == FileChangeKind.Renamed && pending.OldPath is not null && File.Exists(pending.OldPath) && InstallUndoPlanner.IsExecutable(pending.OldPath))
            CopyBackup(_session.Document, pending.OldPath, record);
        else if (pending.Kind == FileChangeKind.Changed && InstallUndoPlanner.IsExecutable(pending.Path))
            CopyBackup(_session.Document, pending.Path, record);

        _session.Document.Files.Add(record);
    }

    private static void CopyBackup(InstallJournalDocument document, string source, FileChangeRecord record)
    {
        try
        {
            var directory = Path.Combine(AppPaths.Backups, document.Id);
            Directory.CreateDirectory(directory);
            var dest = Path.Combine(directory, WinPath.FileName(source) + "-" + Guid.NewGuid().ToString("N")[..8]);
            File.Copy(source, dest, true);
            record.BackupPath = dest;
        }
        catch (Exception ex)
        {
            document.Notes.Add("Could not copy " + source + ". " + ex.Message);
        }
    }

    private void FinishInstallSessionIfDone()
    {
        if (_session is null)
            return;
        var ended = !_processes.ContainsKey(_session.Document.ProcessId) || DateTimeOffset.Now - _session.Document.StartedAt > TimeSpan.FromMinutes(30);
        if (!ended)
            return;

        var document = _session.Document;
        document.EndedAt = DateTimeOffset.Now;
        document.RunEntriesAdded = Except(_session.BaselineRun, _session.LatestRun ?? RegistryGuard.ReadRunValues());
        document.ServicesAdded = RegistryGuard.ReadServices().Where(item => _session.BaselineServices.All(existing => !existing.ValueName!.Equals(item.ValueName, StringComparison.OrdinalIgnoreCase))).ToList();
        document.UninstallEntriesAdded = RegistryGuard.ReadUninstall().Where(item => _session.BaselineUninstall.All(existing => !existing.ValueName!.Equals(item.ValueName, StringComparison.OrdinalIgnoreCase))).ToList();
        var tasks = QueryTasks();
        document.TasksAdded = tasks.Where(task => !_session.BaselineTasks.Contains(task)).ToList();
        var path = Path.Combine(AppPaths.Journals, document.Id + ".json");
        File.WriteAllText(path, JsonSerializer.Serialize(document, new JsonSerializerOptions { WriteIndented = true }));
        Log.Info("Install journal saved " + path);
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
                var mine = (bool)_ui.Invoke(() => YesNoGrok.Ask("Hosts file change", details));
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
            _ui.BeginInvoke(() => AlertForm.ShowAlert("Hosts file restored", "The hosts file was changed by a program and has been restored from the saved copy."));
        }
        catch (Exception ex)
        {
            Log.Error("Hosts protection failed. " + ex.Message);
        }
    }

    private bool ShouldSwallow()
    {
        var window = NativeMethods.GetForegroundWindow();
        NativeMethods.GetWindowThreadProcessId(window, out var pid);
        if ((int)pid == Environment.ProcessId)
            return false;
        return Array.IndexOf(_blockedSnapshot, (int)pid) >= 0;
    }

    private void RememberBlock(int pid, bool blocked)
    {
        if (blocked)
            _blockedPids.Add(pid);
        else
            _blockedPids.Remove(pid);
        _blockedSnapshot = _blockedPids.ToArray();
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
        var window = NativeMethods.GetForegroundWindow();
        NativeMethods.GetWindowThreadProcessId(window, out var pid);
        return _processes.TryGetValue((int)pid, out var process) ? process : null;
    }

    private TrackedProcess? ParentOf(TrackedProcess process) =>
        _processes.TryGetValue(process.ParentPid, out var parent) ? parent : null;

    private string? ParentPath(TrackedProcess process) => ParentOf(process)?.Path;

    private static bool ParentIsInteractive(TrackedProcess? process)
    {
        var parent = process is null ? "" : WinPath.FileName(process.Path);
        return parent is "explorer.exe" or "windowsterminal.exe" or "wt.exe" or "cmd.exe" or "powershell.exe" or "pwsh.exe";
    }

    private static bool IsForeground(IntPtr window) => NativeMethods.GetForegroundWindow() == window;

    private void Publish(string defender, string pause, string? mail)
    {
        _status = new GuardStatus
        {
            Defender = defender,
            Pause = pause,
            Mail = mail ?? (_config.Provider + " via " + AlertMailDefaults.Host(_config.Provider, _config.OutlookSmtp) + " to " + _config.AlertEmail),
        };
    }

    private void Notify(string title, string body) =>
        _ui.BeginInvoke(() => AlertForm.ShowAlert(title, body));

    private void Alert(string subject, string body) =>
        AlertSender.SendInBackground(_config, ProductText.Name + ": " + subject, body);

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
            var path = Environment.GetFolderPath(special);
            if (!string.IsNullOrWhiteSpace(path) && Directory.Exists(path))
                yield return path;
        }

        var downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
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
                Log.Error("Could not create a canary in " + folder + ". " + ex.Message);
            }
        }
    }

    private static bool IsLikelyUserFolder(string path) =>
        !WinPath.IsUnder(path, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles))
        && !WinPath.IsUnder(path, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));

    private static void EnsureHostsBaseline()
    {
        if (!File.Exists(AppPaths.HostsBaseline) && File.Exists(AppPaths.HostsFile))
            File.Copy(AppPaths.HostsFile, AppPaths.HostsBaseline, false);
    }

    private void EnsureDnsBaseline()
    {
        if (_config.DnsBaselines.Count > 0)
            return;
        _config.DnsBaselines = ReadDns();
        _config.Save();
    }

    private static List<DnsNicBaseline> ReadDns()
    {
        var list = new List<DnsNicBaseline>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                continue;

            var addresses = nic.GetIPProperties().DnsAddresses
                .Where(address => address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                .Select(address => address.ToString())
                .Distinct(StringComparer.OrdinalIgnoreCase)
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

    private bool DnsChanged(List<DnsNicBaseline> current)
    {
        if (current.Count != _config.DnsBaselines.Count)
            return true;
        foreach (var nic in current)
        {
            var baseline = _config.DnsBaselines.FirstOrDefault(item => item.InterfaceName.Equals(nic.InterfaceName, StringComparison.OrdinalIgnoreCase));
            if (baseline is null)
                return true;
            var left = baseline.Addresses.OrderBy(item => item, StringComparer.OrdinalIgnoreCase);
            var right = nic.Addresses.OrderBy(item => item, StringComparer.OrdinalIgnoreCase);
            if (!left.SequenceEqual(right, StringComparer.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private void RevertDns()
    {
        foreach (var nic in _config.DnsBaselines)
        {
            if (!DnsRestoreCommands.IsSafeInterfaceName(nic.InterfaceName))
                continue;
            foreach (var command in DnsRestoreCommands.BuildNetsh(nic.InterfaceName, nic.Dhcp, nic.Addresses))
            {
                var result = WindowsCommand.Run("netsh", command);
                Log.Info("netsh DNS restore for " + nic.InterfaceName + " exited " + result.Code + " " + result.StdErr);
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
        var trusted = creator is not null && _config.IsTrusted(IdentityOf(creator).Sha256);
        var windows = creator is not null && ActivityPolicy.IsWindowsComponent(IdentityOf(creator));

        if (_taskFingerprints is null)
        {
            _taskFingerprints = tasks.ToDictionary(task => task.Name, ScheduledTaskGuard.Fingerprint, StringComparer.OrdinalIgnoreCase);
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
        var choice = Ask(new PromptRequest(change.IsNew ? "Scheduled task added" : "Scheduled task changed", details, offerTrust));
        _tasksPending.Remove(change.Task.Name);
        if (choice == PromptChoice.Block)
        {
            if (ScheduledTaskGuard.IsSafeToDelete(change.Task.Name))
                ScheduledTaskQuery.Delete(change.Task.Name);
            else
                Log.Info("Left " + change.Task.Name + " disabled because deleting it is not safe.");
            _taskFingerprints?.Remove(change.Task.Name);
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

    private static List<(IntPtr Hwnd, int Pid, string Title)> EnumerateWindows()
    {
        var list = new List<(IntPtr, int, string)>();
        NativeMethods.EnumWindows((window, _) =>
        {
            if (!NativeMethods.IsWindowVisible(window))
                return true;
            var length = NativeMethods.GetWindowTextLength(window);
            if (length <= 0)
                return true;
            var builder = new System.Text.StringBuilder(length + 1);
            NativeMethods.GetWindowText(window, builder, builder.Capacity);
            NativeMethods.GetWindowThreadProcessId(window, out var pid);
            list.Add((window, (int)pid, builder.ToString()));
            return true;
        }, IntPtr.Zero);
        return list;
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

    private readonly record struct PendingFile(FileChangeKind Kind, string Path, string? OldPath);
}
