using System.IO.Pipes;
using System.Runtime.InteropServices;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>A connected tray icon.</summary>
internal sealed class TrayClient
{
    public TrayClient(IpcConnection connection, int pid, int sessionId)
    {
        Connection = connection;
        Pid = pid;
        SessionId = sessionId;
    }

    public IpcConnection Connection { get; }
    public int Pid { get; }
    public int SessionId { get; }
    public WindowReport? Windows { get; set; }
    public DateTimeOffset ConnectedAt { get; } = DateTimeOffset.Now;
}

/// <summary>
/// The service end of the pipe. The pipe's ACL admits only SYSTEM, Administrators and interactive users,
/// and each client must be the tray program installed next to the service (and signed by the same
/// publisher when the service is signed). Anything else is disconnected before a single frame is read.
/// </summary>
internal sealed class PipeServer : IDisposable
{
    private readonly Func<TrayClient, IpcMessage, Task<IpcMessage?>> _handler;
    private readonly List<TrayClient> _clients = new();
    private readonly object _sync = new();
    private readonly CancellationTokenSource _cancel = new();
    private readonly string _expectedTray;
    private readonly (bool Valid, string? Publisher) _ownSignature;
    private readonly SemaphoreSlim _connected = new(0, int.MaxValue);

    public PipeServer(Func<TrayClient, IpcMessage, Task<IpcMessage?>> handler)
    {
        _handler = handler;
        _expectedTray = Path.Combine(AppContext.BaseDirectory, ServiceSetup.TrayExe);
        var self = Environment.ProcessPath ?? "";
        _ownSignature = self.Length > 0 ? ProcessInspector.ReadSignature(self) : (false, null);
    }

    public event Action<TrayClient>? ClientConnected;

    public IReadOnlyList<TrayClient> Clients
    {
        get
        {
            lock (_sync)
                return _clients.ToList();
        }
    }

    /// <summary>The tray in the console session if there is one, otherwise the newest tray.</summary>
    public TrayClient? Preferred
    {
        get
        {
            var console = (int)WTSGetActiveConsoleSessionId();
            lock (_sync)
            {
                return _clients.Where(client => client.Connection.IsOpen).OrderByDescending(client => client.SessionId == console).ThenByDescending(client => client.ConnectedAt).FirstOrDefault();
            }
        }
    }

    public void Start()
    {
        for (var i = 0; i < 2; i++)
            _ = Task.Run(AcceptLoopAsync);
        Log.Info("Service pipe " + IpcPolicy.PipeName + " is listening. Only " + _expectedTray + " may connect.");
    }

    /// <summary>Waits for a tray to connect, up to <paramref name="timeout"/>.</summary>
    public async Task<TrayClient?> WaitForClientAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        var deadline = DateTimeOffset.Now + timeout;
        while (DateTimeOffset.Now < deadline && !cancellationToken.IsCancellationRequested)
        {
            var client = Preferred;
            if (client is not null)
                return client;
            var left = deadline - DateTimeOffset.Now;
            if (left <= TimeSpan.Zero)
                break;
            try
            {
                await _connected.WaitAsync(left < TimeSpan.FromSeconds(5) ? left : TimeSpan.FromSeconds(5), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        return Preferred;
    }

    public void Broadcast(IpcMessage message)
    {
        foreach (var client in Clients)
            client.Connection.Notify(Clone(message));
    }

    private static IpcMessage Clone(IpcMessage message) => new()
    {
        Type = message.Type,
        Body = message.Body,
    };

    private async Task AcceptLoopAsync()
    {
        while (!_cancel.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                var security = new PipeSecurity();
                security.SetSecurityDescriptorSddlForm(IpcPolicy.PipeSddl);
                pipe = NamedPipeServerStreamAcl.Create(
                    IpcPolicy.PipeName,
                    PipeDirection.InOut,
                    8,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    0,
                    0,
                    security);
                await pipe.WaitForConnectionAsync(_cancel.Token).ConfigureAwait(false);
                if (!Admit(pipe, out var pid, out var session))
                {
                    pipe.Dispose();
                    continue;
                }

                var stream = pipe;
                pipe = null;
                TrayClient? client = null;
                var connection = new IpcConnection(stream, message => _handler(client!, message), "tray " + pid);
                client = new TrayClient(connection, pid, session);
                connection.Closed += _ =>
                {
                    lock (_sync)
                        _clients.Remove(client);
                    Log.Info("Tray icon " + pid + " disconnected.");
                };
                lock (_sync)
                    _clients.Add(client);
                connection.Start();
                Log.Info("Tray icon " + pid + " in session " + session + " connected.");
                _connected.Release();
                try
                {
                    ClientConnected?.Invoke(client);
                }
                catch (Exception ex)
                {
                    Log.Error(ex);
                }
            }
            catch (OperationCanceledException)
            {
                pipe?.Dispose();
                break;
            }
            catch (Exception ex)
            {
                pipe?.Dispose();
                Log.Error("The service pipe failed and will retry. " + ex.Message);
                try
                {
                    await Task.Delay(2000, _cancel.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
    }

    private bool Admit(NamedPipeServerStream pipe, out int pid, out int session)
    {
        pid = 0;
        session = -1;
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out var clientPid))
        {
            Log.Error("A pipe client was refused: its process could not be identified.");
            return false;
        }

        pid = (int)clientPid;
        if (ProcessIdToSessionId(clientPid, out var sessionId))
            session = (int)sessionId;
        var path = ProcessInspector.QueryPath(pid);
        var signature = path.Length > 0 && _ownSignature.Valid ? ProcessInspector.ReadSignature(path) : (false, null);
        if (!IpcPolicy.AcceptClient(_expectedTray, path, _ownSignature.Publisher, _ownSignature.Valid, signature.Item2, signature.Item1))
        {
            Log.Error("A pipe client was refused: process " + pid + " is " + (path.Length > 0 ? path : "unknown") + ", not " + _expectedTray + ".");
            return false;
        }

        return true;
    }

    public void Dispose()
    {
        try { _cancel.Cancel(); } catch { }
        foreach (var client in Clients)
            client.Connection.Close();
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ProcessIdToSessionId(uint processId, out uint sessionId);

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();
}

/// <summary>
/// The service's desktop: questions and notices go to the tray icon over the pipe. A question with no tray
/// connected waits for one; if nobody answers, the change stays neutralized (Block / "no").
/// Undelivered notices are kept (up to 30) and shown when a tray connects.
/// </summary>
internal sealed class PipeGuardUi : IGuardUi
{
    private const int MaxQueuedNotices = 30;
    private readonly PipeServer _server;
    private readonly CancellationToken _stopping;
    private readonly Queue<IpcMessage> _queued = new();
    private readonly object _sync = new();
    private int[] _blocked = Array.Empty<int>();

    public PipeGuardUi(PipeServer server, CancellationToken stopping)
    {
        _server = server;
        _stopping = stopping;
        _server.ClientConnected += OnConnected;
    }

    public PromptAnswer Ask(PromptRequest request)
    {
        var (reply, miss) = Request(IpcMessage.Create(IpcTypes.Prompt, new PromptBody(
            request.Title,
            request.Details,
            request.OfferTrust,
            request.TrustLabel,
            request.BlockLabel,
            request.AllowLabel,
            request.Hint,
            request.FailureChoice.ToString())), request.Title);
        if (reply is null)
            return new PromptAnswer(request.FailureChoice, false, miss ?? "The question was not answered.");
        var body = reply.Read<PromptReply>();
        // A missing Answered flag is an older tray that only sent the button. Explicit false means the window closed.
        if (body is null || body.Answered == false)
            return new PromptAnswer(request.FailureChoice, false, body?.Reason ?? "The question was not answered.");
        var choice = body.Choice ?? request.FailureChoice.ToString();
        return Enum.TryParse<PromptChoice>(choice, true, out var parsed)
            ? new PromptAnswer(parsed, true)
            : new PromptAnswer(request.FailureChoice, false, "The answer could not be read.");
    }

    public void ReviewsChanged() => _server.Broadcast(IpcMessage.Empty(IpcTypes.ReviewChanged));

    public YesNoAnswer YesNo(string title, string details)
    {
        var (reply, miss) = Request(IpcMessage.Create(IpcTypes.YesNo, new YesNoBody(title, details)), title);
        if (reply is null)
            return new YesNoAnswer(false, false, miss ?? "The question was not answered.");
        var body = reply.Read<YesNoReply>();
        if (body is null || body.Answered == false)
            return new YesNoAnswer(false, false, body?.Reason ?? "The question was not answered.");
        return new YesNoAnswer(body.Yes, true);
    }

    private (IpcMessage? Reply, string? MissReason) Request(IpcMessage message, string title)
    {
        try
        {
            var client = _server.WaitForClientAsync(IpcPolicy.NoTrayWait, _stopping).GetAwaiter().GetResult();
            if (client is null)
            {
                var reason = "No tray icon connected within " + (int)IpcPolicy.NoTrayWait.TotalMinutes + " minutes for \"" + title + "\". The change stays blocked.";
                Log.Info(reason);
                return (null, reason);
            }

            return (client.Connection.RequestAsync(message, IpcPolicy.AnswerWait, _stopping).GetAwaiter().GetResult(), null);
        }
        catch (Exception ex)
        {
            Log.Info("\"" + title + "\" was not answered (" + ex.Message + "). The change stays blocked.");
            return (null, ex.Message);
        }
    }

    public void Notify(string title, string body) => Deliver(IpcMessage.Create(IpcTypes.Notify, new NoticeBody(title, body)));

    public void Balloon(string title, string body) => Deliver(IpcMessage.Create(IpcTypes.Balloon, new NoticeBody(title, body)));

    public void OfferUndo(string journalId, string title) => Deliver(IpcMessage.Create(IpcTypes.UndoOffer, new UndoOfferBody(journalId, title)));

    public void PauseStateChanged(PauseStateBody state) => _server.Broadcast(IpcMessage.Create(IpcTypes.PauseState, state));

    private void Deliver(IpcMessage message)
    {
        if (_server.Clients.Count == 0)
        {
            lock (_sync)
            {
                _queued.Enqueue(message);
                while (_queued.Count > MaxQueuedNotices)
                    _queued.Dequeue();
            }

            return;
        }

        _server.Broadcast(message);
    }

    private void OnConnected(TrayClient client)
    {
        List<IpcMessage> pending;
        lock (_sync)
        {
            pending = _queued.ToList();
            _queued.Clear();
        }

        client.Connection.Notify(IpcMessage.Create(IpcTypes.BlockedPids, new BlockedPidsBody(_blocked)));
        foreach (var message in pending)
            client.Connection.Notify(message);
    }

    /// <summary>Only the tray whose desktop listed this window gets the close request; handles are per desktop.</summary>
    public void CloseWindow(IntPtr hwnd)
    {
        var value = hwnd.ToInt64();
        foreach (var client in _server.Clients)
        {
            if (client.Windows?.Windows.Any(window => window.Hwnd == value) == true)
                client.Connection.Notify(IpcMessage.Create(IpcTypes.CloseWindow, new WindowHandleBody(value)));
        }
    }

    public void SetBlockedPids(int[] pids)
    {
        _blocked = pids;
        _server.Broadcast(IpcMessage.Create(IpcTypes.BlockedPids, new BlockedPidsBody(pids)));
    }

    public RecycleFilesReply RecycleFiles(IReadOnlyList<string> paths)
    {
        var client = _server.Preferred ?? _server.Clients.FirstOrDefault();
        if (client is null)
            return RecycleBin.Send(paths);
        try
        {
            var reply = client.Connection.RequestAsync(
                IpcMessage.Create(IpcTypes.RecycleFiles, new RecycleFilesBody(paths.ToList())),
                TimeSpan.FromSeconds(30),
                _stopping).GetAwaiter().GetResult();
            return reply.Read<RecycleFilesReply>() ?? new RecycleFilesReply(new List<string>(), paths.Select(path => new RecycleFailure(path, "The tray did not recycle the file.")).ToList());
        }
        catch (Exception ex)
        {
            Log.Info("The tray could not recycle the archive. " + ex.Message);
            return new RecycleFilesReply(new List<string>(), paths.Select(path => new RecycleFailure(path, ex.Message)).ToList());
        }
    }

    public string? ReadAddressBar(IntPtr hwnd)
    {
        var value = hwnd.ToInt64();
        var client = _server.Clients.FirstOrDefault(item => item.Windows?.Windows.Any(window => window.Hwnd == value) == true);
        if (client is null)
            return null;
        try
        {
            var reply = client.Connection.RequestAsync(IpcMessage.Create(IpcTypes.ReadAddressBar, new WindowHandleBody(value)), TimeSpan.FromSeconds(5), _stopping).GetAwaiter().GetResult();
            return reply.Read<TextBody>()?.Text;
        }
        catch (Exception ex)
        {
            Log.Info("The tray could not read the address bar. " + ex.Message);
            return null;
        }
    }

    /// <summary>Windows on every connected desktop (fake sign-in windows can appear in any session).</summary>
    public IReadOnlyList<DesktopWindow> Windows() =>
        _server.Clients.SelectMany(client => client.Windows?.Windows ?? new List<DesktopWindow>()).ToList();

    public int ForegroundPid => _server.Preferred?.Windows?.ForegroundPid ?? 0;

    public IntPtr ForegroundHwnd => new(_server.Preferred?.Windows?.ForegroundHwnd ?? 0);
}
