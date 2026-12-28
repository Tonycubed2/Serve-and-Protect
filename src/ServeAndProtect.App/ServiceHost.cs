using System.ServiceProcess;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>Entry point of ServeAndProtect.Service.exe.</summary>
public static class ServiceEntry
{
    public static int Run(string[] args)
    {
        AppPaths.LogFileName = "serve-and-protect-service.log";
        if (args.Any(arg => arg.Equals("--ensure-defender", StringComparison.OrdinalIgnoreCase)))
            return DefenderSafetyNet.EnsureDefender();

        AppDomain.CurrentDomain.UnhandledException += (_, eventArgs) =>
        {
            Log.Error("The service crashed. " + (eventArgs.ExceptionObject?.ToString() ?? ""));
            // Windows restarts the service (recovery: restart three times). Until then Defender is on.
            DefenderSafetyNet.EnableNow();
        };
        TaskScheduler.UnobservedTaskException += (_, eventArgs) =>
        {
            Log.Error("An unobserved task failed. " + eventArgs.Exception);
            eventArgs.SetObserved();
        };

        if (args.Any(arg => arg.Equals("--console", StringComparison.OrdinalIgnoreCase)))
        {
            // Troubleshooting only: run the service's work in this window (as administrator) until Enter.
            var runtime = new ProtectionRuntime();
            runtime.Start();
            Console.WriteLine(ProductText.Name + " service is running in this window. Press Enter to stop.");
            Console.ReadLine();
            runtime.Stop();
            return 0;
        }

        ServiceBase.Run(new ProtectionWindowsService());
        return 0;
    }
}

internal sealed class ProtectionWindowsService : ServiceBase
{
    private readonly ProtectionRuntime _runtime = new();

    public ProtectionWindowsService()
    {
        ServiceName = ServiceSetup.ServiceName;
        CanStop = true;
        CanShutdown = true;
        CanHandleSessionChangeEvent = true;
        CanPauseAndContinue = false;
        AutoLog = true;
    }

    protected override void OnStart(string[] args) => _runtime.Start();

    protected override void OnStop()
    {
        RequestAdditionalTime(20000);
        _runtime.Stop();
    }

    protected override void OnShutdown() => _runtime.Stop();

    protected override void OnSessionChange(SessionChangeDescription changeDescription) =>
        _runtime.OnSessionChange(changeDescription.Reason);
}

/// <summary>
/// The service's work: the guard engine (with the pipe as its desktop), the pipe server and the
/// Defender safety net. Start returns at once; the engine starts on a worker thread.
/// </summary>
internal sealed class ProtectionRuntime
{
    private readonly object _sync = new();
    private readonly CancellationTokenSource _stopping = new();
    private PipeServer? _server;
    private PipeGuardUi? _ui;
    private GuardEngine? _engine;
    private Mutex? _mutex;
    private int _stopped;

    public void Start()
    {
        Log.Info(ProductText.Name + " service " + ProductVersion.Display + " is starting.");
        try
        {
            AppPaths.Ensure();
            SecretStore.SecureFolder();
            CrashDumpRegistration.Ensure();
            SettingsFile.Migrate();
            UserExitMarker.Clear();
            try
            {
                _mutex = new Mutex(true, StartupTasks.MutexName, out var created);
                if (!created)
                    Log.Info("Another Serve and Protect guard holds the lock (an older portable copy?). The service keeps going; close the other copy.");
            }
            catch (AbandonedMutexException)
            {
                // The previous owner crashed; this process owns it now.
            }

            _server = new PipeServer(HandleAsync);
            _ui = new PipeGuardUi(_server, _stopping.Token);
            _server.Start();
            BackgroundUpdater.Start(_stopping.Token);
        }
        catch (Exception ex)
        {
            Log.Error("The service could not start its pipe. " + ex);
        }

        _ = Task.Run(StartEngine);
    }

    private void StartEngine()
    {
        try
        {
            UserScope.Refresh();
            lock (_sync)
            {
                if (_stopping.IsCancellationRequested || _ui is null)
                    return;
                _engine = new GuardEngine(UserConfig.Load(), _ui);
                _engine.Start();
            }
        }
        catch (Exception ex)
        {
            Log.Error("Protection did not start. " + ex);
            DefenderSafetyNet.EnableNow();
        }
    }

    private void TryStartProtection()
    {
        lock (_sync)
        {
            if (_engine is null || _engine.ProtectionRunning)
                return;
            // Setup may have been finished in the tray, which wrote config.json directly: take its choices.
            var saved = UserConfig.Load();
            if (saved.FirstRunComplete && !_engine.Config.FirstRunComplete)
                _engine.ApplyUserSettings(saved.ToPatch());
            if (SetupIniStore.ProtectionMayStart(_engine.Config))
            {
                Log.Info("Setup is finished, so protection is starting.");
                _engine.Start();
            }
        }
    }

    /// <summary>Someone else signed in at the console: watch their folders and registry instead.</summary>
    public void OnSessionChange(SessionChangeReason reason)
    {
        if (reason is not (SessionChangeReason.SessionLogon or SessionChangeReason.ConsoleConnect or SessionChangeReason.SessionUnlock))
            return;
        _ = Task.Run(() =>
        {
            try
            {
                if (!UserScope.Refresh())
                    return;
                Log.Info("A different user is at the console. Restarting protection for them.");
                GuardEngine? old;
                lock (_sync)
                {
                    old = _engine;
                    _engine = null;
                }

                old?.Dispose();
                StartEngine();
            }
            catch (Exception ex)
            {
                Log.Error(ex);
            }
        });
    }

    public void Stop()
    {
        if (Interlocked.Exchange(ref _stopped, 1) == 1)
            return;
        Log.Info(ProductText.Name + " service is stopping. Defender real-time protection is turned back on.");
        try { _stopping.Cancel(); } catch { }
        try { BackgroundUpdater.Stop(); } catch (Exception ex) { Log.Error(ex); }
        try { _server?.Dispose(); } catch (Exception ex) { Log.Error(ex); }
        GuardEngine? engine;
        lock (_sync)
        {
            engine = _engine;
            _engine = null;
        }

        try
        {
            if (engine is not null)
                engine.Dispose();
            else
                DefenderSafetyNet.EnableNow();
        }
        catch (Exception ex)
        {
            Log.Error(ex);
            DefenderSafetyNet.EnableNow();
        }

        try { _mutex?.ReleaseMutex(); } catch { }
        try { _mutex?.Dispose(); } catch { }
        Log.Info(ProductText.Name + " service stopped.");
    }

    private async Task<IpcMessage?> HandleAsync(TrayClient client, IpcMessage message)
    {
        var engine = _engine;
        IpcMessage? reply;
        switch (message.Type)
        {
            case IpcTypes.Hello:
                var hello = message.Read<HelloBody>();
                Log.Info("Tray " + client.Pid + " says hello (version " + (hello?.Version ?? "?") + ", user " + (hello?.User ?? "?") + ").");
                reply = IpcMessage.Create(IpcTypes.Hello, new HelloReply(
                    ProductVersion.Display,
                    engine?.ProtectionRunning == true,
                    engine is not null && SetupIniStore.ProtectionMayStart(engine.Config)));
                break;
            case IpcTypes.Windows:
                client.Windows = message.Read<WindowReport>();
                return null;
            case IpcTypes.UpdateGame:
                GameActivityProbe.RememberTrayReport(message.Read<GameActivityReport>());
                return null;
            case IpcTypes.Status:
                var status = engine?.Status ?? new GuardStatus { Defender = "The service is starting." };
                var pause = engine?.PauseState ?? new PauseStateBody(false, false, new List<string>());
                reply = IpcMessage.Create(IpcTypes.Status, new StatusBody(
                    status.Defender, status.Pause, status.Hosts, status.Dns, status.Restore, status.Ransomware, status.Mail,
                    engine?.TamperProtected, engine?.ProtectionRunning == true, ProductVersion.Display,
                    pause.DefenderPaused, pause.Programs));
                break;
            case IpcTypes.PauseState:
                reply = IpcMessage.Create(IpcTypes.PauseState, engine?.PauseState ?? new PauseStateBody(false, false, new List<string>()));
                break;
            case IpcTypes.ConfigPatch:
                var patch = message.Read<UserSettingsPatch>() ?? throw new InvalidDataException("No settings were sent.");
                Require(engine).ApplyUserSettings(patch);
                TryStartProtection();
                reply = IpcMessage.Create(IpcTypes.ConfigPatch, new Ack(true));
                break;
            case IpcTypes.SettingsChanged:
                SettingsFile.Migrate();
                TryStartProtection();
                reply = IpcMessage.Create(IpcTypes.SettingsChanged, new Ack(true, engine?.ProtectionRunning == true ? "Protection is running." : "Protection waits for setup."));
                break;
            case IpcTypes.GuardRead:
                var kind = message.Read<GuardKindBody>()!.Kind;
                reply = IpcMessage.Create(IpcTypes.GuardRead, new GuardItemsBody(Require(engine).Monitor.Read(kind)?.ToList()));
                break;
            case IpcTypes.GuardStatusOf:
                var item = message.Read<GuardItem>() ?? throw new InvalidDataException("No item was sent.");
                reply = IpcMessage.Create(IpcTypes.GuardStatusOf, new TextBody(Require(engine).Monitor.StatusOf(item)));
                break;
            case IpcTypes.GuardEvents:
                reply = IpcMessage.Create(IpcTypes.GuardEvents, new GuardEventsBody(Require(engine).Monitor.Events(message.Read<GuardKindBody>()!.Kind).ToList()));
                break;
            case IpcTypes.GuardRestore:
                var id = message.Read<RestoreBody>()?.RecordId ?? "";
                var record = QuarantineStore.All().FirstOrDefault(entry => entry.Id == id && !entry.Restored)
                    ?? throw new InvalidOperationException("That quarantined item was not found.");
                Require(engine).Monitor.RestoreFromWindow(record);
                reply = IpcMessage.Create(IpcTypes.GuardRestore, new Ack(true));
                break;
            case IpcTypes.GuardOwnBegin:
                Require(engine).Monitor.BeginOwnChange(message.Read<GuardKindBody>()!.Kind);
                reply = IpcMessage.Create(IpcTypes.GuardOwnBegin, new Ack(true));
                break;
            case IpcTypes.GuardOwnEnd:
                Require(engine).Monitor.EndOwnChange(message.Read<GuardKindBody>()!.Kind);
                reply = IpcMessage.Create(IpcTypes.GuardOwnEnd, new Ack(true));
                break;
            case IpcTypes.AiOverride:
                var over = message.Read<AiOverrideBody>() ?? throw new InvalidDataException("No decision was sent.");
                reply = IpcMessage.Create(IpcTypes.AiOverride, new TextBody(Require(engine).OverrideAiDecision(over.DecisionId, over.Action)));
                break;
            case IpcTypes.QuarantineList:
                reply = IpcMessage.Create(IpcTypes.QuarantineList, Require(engine).QuarantineList());
                break;
            case IpcTypes.QuarantineAct:
                var act = message.Read<QuarantineActBody>() ?? throw new InvalidDataException("No action was sent.");
                reply = IpcMessage.Create(IpcTypes.QuarantineAct, Require(engine).QuarantineAct(act.Ids, act.Action, act.ConfirmedThreats));
                break;
            case IpcTypes.Inspect:
                var inspect = message.Read<InspectRequest>() ?? throw new InvalidDataException("No item was sent.");
                reply = IpcMessage.Create(IpcTypes.Inspect, Require(engine).Inspect(inspect));
                break;
            case IpcTypes.InspectDelete:
                var delete = message.Read<InspectDeleteBody>() ?? throw new InvalidDataException("No item was sent.");
                reply = IpcMessage.Create(IpcTypes.InspectDelete, Require(engine).InspectDelete(delete.EntryId));
                break;
            case IpcTypes.RestorePointCreate:
                reply = IpcMessage.Create(IpcTypes.RestorePointCreate, engine?.CreateRestorePoint() ?? RestorePointMaker.Create());
                break;
            case IpcTypes.UndoWaiting:
                reply = IpcMessage.Create(IpcTypes.UndoWaiting, new UndoWaitingBody(Require(engine).UndoWaiting()));
                break;
            case IpcTypes.ReviewsWaiting:
                reply = IpcMessage.Create(IpcTypes.ReviewsWaiting, new ReviewsWaitingBody(Require(engine).ReviewsWaiting()));
                break;
            case IpcTypes.UndoAnswer:
                var answer = message.Read<UndoAnswerBody>() ?? throw new InvalidDataException("No answer was sent.");
                reply = IpcMessage.Create(IpcTypes.UndoAnswer, Require(engine).UndoAnswer(answer.JournalId, answer.Action));
                break;
            case IpcTypes.GuardRecovery:
                engine?.Monitor.RequestRecoveryCheck();
                return null;
            case IpcTypes.UpdateStatus:
                reply = IpcMessage.Create(IpcTypes.UpdateStatus, BackgroundUpdater.CurrentStatus());
                break;
            case IpcTypes.UpdateCheck:
                var check = message.Read<UpdateCheckBody>() ?? new UpdateCheckBody(true, SetupIniStore.Load().AutoUpdate);
                reply = IpcMessage.Create(IpcTypes.UpdateCheck, await BackgroundUpdater.CheckNowAsync(check.Force, check.InstallIfNewer, CancellationToken.None, check.Manual).ConfigureAwait(false));
                break;
            case IpcTypes.UpdateSetAuto:
                var auto = message.Read<UpdateAutoBody>() ?? new UpdateAutoBody(true);
                reply = IpcMessage.Create(IpcTypes.UpdateSetAuto, BackgroundUpdater.SetAutoUpdate(auto.Enabled));
                break;
            case IpcTypes.UpdateSetSchedule:
                var schedule = message.Read<UpdateScheduleBody>() ?? new UpdateScheduleBody(true, "interval", 60, "03:00", "Sunday", "03:00");
                reply = IpcMessage.Create(IpcTypes.UpdateSetSchedule, BackgroundUpdater.SetSchedule(schedule));
                break;
            default:
                Log.Info("Unknown request " + message.Type + " from tray " + client.Pid + ".");
                reply = new IpcMessage { Type = message.Type, Error = "Unknown request " + message.Type };
                break;
        }

        return reply;
    }

    private static GuardEngine Require(GuardEngine? engine) =>
        engine ?? throw new InvalidOperationException("Protection is restarting. Try again in a few seconds.");
}

/// <summary>settings.ini schema upgrades, run by the service at start and by the installer.</summary>
internal static class SettingsFile
{
    public static void Migrate()
    {
        try
        {
            if (!File.Exists(SetupIniStore.FilePath))
                return;
            var text = File.ReadAllText(SetupIniStore.FilePath);
            var result = SettingsMigrator.Migrate(text);
            if (!result.Changed)
                return;
            File.Copy(SetupIniStore.FilePath, SetupIniStore.FilePath + ".schema" + result.FromVersion + ".bak", overwrite: true);
            File.WriteAllText(SetupIniStore.FilePath, result.Text);
            Log.Info("settings.ini moved from schema " + result.FromVersion + " to " + result.ToVersion + ": " + string.Join("; ", result.Changes) + ". The old file is kept as settings.ini.schema" + result.FromVersion + ".bak.");
        }
        catch (Exception ex)
        {
            Log.Error("settings.ini could not be migrated. " + ex.Message);
        }
    }
}
