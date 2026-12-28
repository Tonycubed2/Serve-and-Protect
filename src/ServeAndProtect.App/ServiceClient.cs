using System.IO.Pipes;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// The tray's link to the service: answers its questions with the usual windows, reports this desktop's
/// windows for the fake sign-in check, swallows keys for blocked programs, and gives the tray's windows
/// (guard lists, Defender settings, status) the service's view.
/// </summary>
internal sealed class ServiceClient : IGuardControl, IGuardMonitor, IDisposable
{
    private readonly Control _ui;
    private readonly SessionAgent _agent;
    private readonly UserConfig _config;
    private readonly CancellationTokenSource _cancel = new();
    private readonly SemaphoreSlim _promptGate = new(1, 1);
    private IpcConnection? _connection;
    private System.Threading.Timer? _windowsTimer;
    private System.Threading.Timer? _statusTimer;
    private System.Threading.Timer? _gameTimer;
    private WindowReport? _lastReport;
    private DateTimeOffset _lastReportSent = DateTimeOffset.MinValue;
    private GuardStatus _status = new() { Defender = "Connecting to the Serve and Protect service…" };
    private bool? _tamper;
    private bool _running;
    private int _disposed;

    public ServiceClient(Control ui, SessionAgent agent, UserConfig config)
    {
        _ui = ui;
        _agent = agent;
        _config = config;
    }

    public event Action<string, string>? BalloonRequested;
    public event Action<string, string>? UndoOffered;
    public event Action? ReviewsNeedShowing;
    public event Action<bool>? ConnectionChanged;
    public event Action<PauseStateBody>? PauseStateChanged;

    public bool Connected => _connection?.IsOpen == true;

    public UserConfig Config => _config;
    public GuardStatus Status => _status;
    public bool? TamperProtected => _tamper;
    public IGuardMonitor Guards => this;
    public bool ProtectionRunning => _running && Connected;
    public string? ServiceVersion { get; private set; }

    public bool WaitUntilConnected(TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (Connected)
                return true;
            Thread.Sleep(200);
        }
        return Connected;
    }

    public void Start()
    {
        UserConfig.SaveRedirect = SendSettings;
        _ = Task.Run(ConnectLoopAsync);
        _windowsTimer = new System.Threading.Timer(_ => ReportWindows(), null, 1000, 1000);
        _statusTimer = new System.Threading.Timer(_ => RefreshStatus(), null, 1500, 3000);
        _gameTimer = new System.Threading.Timer(_ => ReportGameActivity(), null, 2000, 3000);
    }

    private async Task ConnectLoopAsync()
    {
        var logged = false;
        while (!_cancel.IsCancellationRequested)
        {
            if (!Connected)
            {
                try
                {
                    var pipe = new NamedPipeClientStream(".", IpcPolicy.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
                    await pipe.ConnectAsync(2000, _cancel.Token).ConfigureAwait(false);
                    var connection = new IpcConnection(pipe, HandleAsync, "service");
                    connection.Closed += _ =>
                    {
                        Log.Info("Lost the connection to the service.");
                        _running = false;
                        ConnectionChanged?.Invoke(false);
                    };
                    connection.Start();
                    _connection = connection;
                    var hello = await connection.RequestAsync(
                        IpcMessage.Create(IpcTypes.Hello, new HelloBody(ProductVersion.Display, Environment.ProcessId, System.Diagnostics.Process.GetCurrentProcess().SessionId, Environment.UserDomainName + "\\" + Environment.UserName)),
                        IpcPolicy.RequestWait).ConfigureAwait(false);
                    var reply = hello.Read<HelloReply>();
                    ServiceVersion = reply?.Version;
                    _running = reply?.ProtectionRunning == true;
                    _lastReportSent = DateTimeOffset.MinValue;
                    Log.Info("Connected to the Serve and Protect service " + ServiceVersion + ". Protection " + (_running ? "is running." : "is waiting for setup."));
                    logged = false;
                    ConnectionChanged?.Invoke(true);
                    if (!_running)
                        NotifySettingsChanged();
                    await QueryPauseStateAsync(connection).ConfigureAwait(false);
                    RefreshStatus();
                }
                catch (OperationCanceledException) when (_cancel.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    if (!logged)
                        Log.Info("The Serve and Protect service is not reachable yet. " + ex.Message);
                    logged = true;
                    _status = new GuardStatus { Defender = "The Serve and Protect service is not running." };
                }
            }

            try
            {
                await Task.Delay(Connected ? 5000 : 3000, _cancel.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task<IpcMessage?> HandleAsync(IpcMessage message)
    {
        switch (message.Type)
        {
            case IpcTypes.Prompt:
            {
                var body = message.Read<PromptBody>()!;
                var failure = Enum.TryParse<PromptChoice>(body.FailureChoice, true, out var parsedFailure) ? parsedFailure : PromptChoice.Block;
                var answer = await OnUiAsync(() => PromptForm.ShowPrompt(new PromptRequest(
                    body.Title,
                    body.Details,
                    body.OfferTrust,
                    body.TrustLabel,
                    BlockLabel: body.BlockLabel,
                    AllowLabel: body.AllowLabel,
                    Hint: body.Hint,
                    FailureChoice: failure)), new PromptAnswer(failure, false, "The question could not be shown.")).ConfigureAwait(false);
                return IpcMessage.Create(IpcTypes.Prompt, new PromptReply(answer.Choice.ToString(), answer.Answered, answer.Reason));
            }
            case IpcTypes.YesNo:
            {
                var body = message.Read<YesNoBody>()!;
                var answer = await OnUiAsync(() => YesNoGrok.Ask(body.Title, body.Details), new YesNoAnswer(false, false, "The question could not be shown.")).ConfigureAwait(false);
                return IpcMessage.Create(IpcTypes.YesNo, new YesNoReply(answer.Yes, answer.Answered, answer.Reason));
            }
            case IpcTypes.Notify:
            {
                var body = message.Read<NoticeBody>()!;
                if (!_ui.IsDisposed && _ui.IsHandleCreated)
                    _ui.BeginInvoke(() => AlertForm.ShowAlert(body.Title, body.Body));
                return null;
            }
            case IpcTypes.Balloon:
            {
                var body = message.Read<NoticeBody>()!;
                BalloonRequested?.Invoke(body.Title, body.Body);
                return null;
            }
            case IpcTypes.UndoOffer:
            {
                var body = message.Read<UndoOfferBody>()!;
                UndoOffered?.Invoke(body.JournalId, body.Title);
                return null;
            }
            case IpcTypes.ReviewChanged:
                ReviewsNeedShowing?.Invoke();
                return null;
            case IpcTypes.CloseWindow:
            {
                var hwnd = message.Read<WindowHandleBody>()!.Hwnd;
                if (_lastReport?.Windows.Any(window => window.Hwnd == hwnd) == true)
                    SessionAgent.Close(new IntPtr(hwnd));
                return null;
            }
            case IpcTypes.PauseState:
            {
                var state = message.Read<PauseStateBody>();
                if (state is not null)
                    PauseStateChanged?.Invoke(state);
                return null;
            }
            case IpcTypes.BlockedPids:
                _agent.SetBlocked(message.Read<BlockedPidsBody>()?.Pids ?? Array.Empty<int>());
                return null;
            case IpcTypes.ReadAddressBar:
            {
                var hwnd = message.Read<WindowHandleBody>()!.Hwnd;
                var known = _lastReport?.Windows.Any(window => window.Hwnd == hwnd) == true;
                return IpcMessage.Create(IpcTypes.ReadAddressBar, new TextBody(known ? AddressBarReader.TryRead(new IntPtr(hwnd)) : null));
            }
            case IpcTypes.RecycleFiles:
            {
                var body = message.Read<RecycleFilesBody>() ?? new RecycleFilesBody(new List<string>());
                return IpcMessage.Create(IpcTypes.RecycleFiles, RecycleBin.Send(body.Paths));
            }
            default:
                return new IpcMessage { Type = message.Type, Error = "The tray does not know " + message.Type };
        }
    }

    /// <summary>Questions are shown one at a time on the UI thread.</summary>
    private async Task<T> OnUiAsync<T>(Func<T> show, T fallback)
    {
        await _promptGate.WaitAsync(_cancel.Token).ConfigureAwait(false);
        try
        {
            if (_ui.IsDisposed || !_ui.IsHandleCreated)
                return fallback;
            return (T)_ui.Invoke(show)!;
        }
        catch (Exception ex)
        {
            Log.Error("A question could not be shown. " + ex.Message);
            return fallback;
        }
        finally
        {
            _promptGate.Release();
        }
    }

    private void ReportWindows()
    {
        var connection = _connection;
        if (connection is null || !connection.IsOpen)
            return;
        try
        {
            var windows = SessionAgent.EnumerateWindows();
            var (hwnd, pid) = SessionAgent.Foreground();
            var report = new WindowReport(windows, hwnd.ToInt64(), pid);
            var same = _lastReport is not null
                && _lastReport.ForegroundHwnd == report.ForegroundHwnd
                && _lastReport.Windows.SequenceEqual(report.Windows);
            _lastReport = report;
            if (same && DateTimeOffset.Now - _lastReportSent < TimeSpan.FromSeconds(15))
                return;
            _lastReportSent = DateTimeOffset.Now;
            connection.Notify(IpcMessage.Create(IpcTypes.Windows, report));
        }
        catch (Exception ex)
        {
            Log.Info("Could not report desktop windows. " + ex.Message);
        }
    }

    /// <summary>
    /// The service runs in Session 0 and cannot call SHQueryUserNotificationState for this desktop.
    /// The tray reports fullscreen, busy and game-process signals from the signed-in session.
    /// </summary>
    private void ReportGameActivity()
    {
        var connection = _connection;
        if (connection is null || !connection.IsOpen)
            return;
        try
        {
            connection.Notify(IpcMessage.Create(IpcTypes.UpdateGame, GameActivityProbe.CaptureLocal(_config.CheckedExecutables)));
        }
        catch (Exception ex)
        {
            Log.Info("Could not report game activity. " + ex.Message);
        }
    }

    private void RefreshStatus()
    {
        var connection = _connection;
        if (connection is null || !connection.IsOpen)
            return;
        _ = Task.Run(async () =>
        {
            try
            {
                var reply = await connection.RequestAsync(IpcMessage.Empty(IpcTypes.Status), IpcPolicy.RequestWait).ConfigureAwait(false);
                var body = reply.Read<StatusBody>();
                if (body is null)
                    return;
                _status = new GuardStatus
                {
                    Defender = body.Defender,
                    Pause = body.Pause,
                    Hosts = body.Hosts,
                    Dns = body.Dns,
                    Restore = body.Restore,
                    Ransomware = body.Ransomware,
                    Mail = body.Mail,
                };
                _tamper = body.TamperProtected;
                _running = body.ProtectionRunning;
                ServiceVersion = body.ServiceVersion;
                PauseStateChanged?.Invoke(new PauseStateBody(body.ProtectionRunning, body.DefenderPaused, body.PausePrograms ?? new List<string>()));
            }
            catch (Exception ex)
            {
                Log.Info("Could not read the service status. " + ex.Message);
            }
        });
    }

    private async Task QueryPauseStateAsync(IpcConnection connection)
    {
        try
        {
            var reply = await connection.RequestAsync(IpcMessage.Empty(IpcTypes.PauseState), IpcPolicy.RequestWait).ConfigureAwait(false);
            var state = reply.Read<PauseStateBody>();
            if (state is not null)
                PauseStateChanged?.Invoke(state);
        }
        catch (Exception ex)
        {
            Log.Info("Could not read the Defender pause state. " + ex.Message);
        }
    }

    private T Request<T>(string type, object? body, string what, TimeSpan? wait = null)
    {
        var connection = _connection;
        if (connection is null || !connection.IsOpen)
            throw new InvalidOperationException("The Serve and Protect service is not running, so " + what + " is not available.");
        var message = body is null ? IpcMessage.Empty(type) : IpcMessage.Create(type, body);
        var reply = Task.Run(() => connection.RequestAsync(message, wait ?? IpcPolicy.RequestWait)).GetAwaiter().GetResult();
        return reply.Read<T>()!;
    }

    /// <summary>A window saved settings: hand the user's choices to the service, which owns config.json.</summary>
    private bool SendSettings(UserConfig config)
    {
        if (!Connected)
        {
            Log.Info("The service is not connected, so settings were written to config.json directly. The service reads them when it starts.");
            return false;
        }

        try
        {
            var ack = Request<Ack>(IpcTypes.ConfigPatch, config.ToPatch(), "saving settings");
            return ack.Ok;
        }
        catch (Exception ex)
        {
            Log.Error("The service did not take the settings. " + ex.Message);
            MessageBox.Show("The Serve and Protect service did not save these settings: " + ex.Message, ProductText.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return true;
        }
    }

    /// <summary>settings.ini changed (setup finished, a model was picked): the service re-reads it.</summary>
    public void NotifySettingsChanged()
    {
        try
        {
            if (Connected)
                Request<Ack>(IpcTypes.SettingsChanged, null, "settings");
        }
        catch (Exception ex)
        {
            Log.Error("Could not tell the service about new settings. " + ex.Message);
        }
    }

    public void UpdateCheckedPrograms(IReadOnlyList<string> paths)
    {
        _config.CheckedExecutables = paths.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        _config.Save();
    }

    public string OverrideAiDecision(string decisionId, string action) =>
        Request<TextBody>(IpcTypes.AiOverride, new AiOverrideBody(decisionId, action), "the AI override").Text ?? "";

    public InspectionReport Inspect(InspectRequest request) =>
        Request<InspectionReport>(IpcTypes.Inspect, request, "the examination details", IpcPolicy.LongRequestWait);

    public QuarantineActReply InspectDelete(string entryId) =>
        Request<QuarantineActReply>(IpcTypes.InspectDelete, new InspectDeleteBody(entryId), "deleting the file", IpcPolicy.LongRequestWait);

    public RestorePointReply CreateRestorePoint() =>
        Request<RestorePointReply>(IpcTypes.RestorePointCreate, null, "creating a restore point", IpcPolicy.LongRequestWait);

    public QuarantineListBody QuarantineList() =>
        Request<QuarantineListBody>(IpcTypes.QuarantineList, null, "the Quarantine list", IpcPolicy.LongRequestWait);

    public QuarantineActReply QuarantineAct(IReadOnlyList<string> ids, string action, IReadOnlyList<string>? confirmedThreats) =>
        Request<QuarantineActReply>(IpcTypes.QuarantineAct, new QuarantineActBody(ids.ToList(), action, confirmedThreats?.ToList()), "this Quarantine action", IpcPolicy.LongRequestWait);

    public List<PendingUndoOffer> UndoWaiting() =>
        Request<UndoWaitingBody>(IpcTypes.UndoWaiting, null, "the waiting install questions").Offers;

    public List<BlockedReview> ReviewsWaiting() =>
        Request<ReviewsWaitingBody>(IpcTypes.ReviewsWaiting, null, "the blocked changes still waiting").Reviews ?? new List<BlockedReview>();

    public QuarantineActReply UndoAnswer(string journalId, string action) =>
        Request<QuarantineActReply>(IpcTypes.UndoAnswer, new UndoAnswerBody(journalId, action), "this answer", IpcPolicy.LongRequestWait);

    // ---------- IGuardMonitor ----------

    public IReadOnlyList<GuardItem>? Read(GuardKind kind) =>
        Request<GuardItemsBody>(IpcTypes.GuardRead, new GuardKindBody(kind), "this list").Items;

    public string StatusOf(GuardItem item) =>
        Request<TextBody>(IpcTypes.GuardStatusOf, item, "the item status").Text ?? "";

    public IReadOnlyList<GuardEventRecord> Events(GuardKind kind) =>
        Request<GuardEventsBody>(IpcTypes.GuardEvents, new GuardKindBody(kind), "the event list").Events;

    public void RestoreFromWindow(QuarantineRecord record) =>
        Request<Ack>(IpcTypes.GuardRestore, new RestoreBody(record.Id), "Restore");

    public void RunOwnChange(GuardKind kind, Action change)
    {
        var told = false;
        try
        {
            Request<Ack>(IpcTypes.GuardOwnBegin, new GuardKindBody(kind), "this change");
            told = true;
        }
        catch (Exception ex)
        {
            Log.Info("The service was not told about this change in advance. " + ex.Message);
        }

        try
        {
            change();
        }
        finally
        {
            if (told)
            {
                try
                {
                    Request<Ack>(IpcTypes.GuardOwnEnd, new GuardKindBody(kind), "this change");
                }
                catch (Exception ex)
                {
                    Log.Error(ex);
                }
            }
        }
    }

    public void RequestRecoveryCheck() => _connection?.Notify(IpcMessage.Empty(IpcTypes.GuardRecovery));

    public UpdateStatus ReadUpdateStatus() =>
        Request<UpdateStatus>(IpcTypes.UpdateStatus, null, "the update status");

    public UpdateStatus CheckForUpdates(bool force, bool installIfNewer, bool manual = false) =>
        Request<UpdateStatus>(IpcTypes.UpdateCheck, new UpdateCheckBody(force, installIfNewer, manual), "the update check", IpcPolicy.LongRequestWait);

    public UpdateStatus SetAutoUpdate(bool enabled) =>
        Request<UpdateStatus>(IpcTypes.UpdateSetAuto, new UpdateAutoBody(enabled), "the auto-update setting");

    public UpdateStatus SetUpdateSchedule(UpdateSchedule schedule) =>
        Request<UpdateStatus>(IpcTypes.UpdateSetSchedule, new UpdateScheduleBody(
            schedule.AutoUpdate,
            UpdateSchedule.FormatMode(schedule.Mode),
            schedule.IntervalMinutes,
            UpdateSchedule.FormatTime(schedule.DailyTime),
            UpdateSchedule.FormatDays(schedule.WeeklyDays),
            UpdateSchedule.FormatTime(schedule.WeeklyTime)), "the update schedule");

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1)
            return;
        UserConfig.SaveRedirect = null;
        try { _cancel.Cancel(); } catch { }
        try { _windowsTimer?.Dispose(); } catch { }
        try { _statusTimer?.Dispose(); } catch { }
        try { _gameTimer?.Dispose(); } catch { }
        try { _connection?.Close(); } catch { }
    }
}
