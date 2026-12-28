using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Everything the guard engine needs from the signed-in user's desktop. In the installed build the
/// engine runs in the service and this goes over the pipe to the tray icon. In a portable build the
/// tray hosts the engine and talks to its own windows directly.
/// </summary>
internal interface IGuardUi
{
    PromptAnswer Ask(PromptRequest request);
    void ReviewsChanged();
    YesNoAnswer YesNo(string title, string details);
    void Notify(string title, string body);
    void Balloon(string title, string body);
    void OfferUndo(string journalId, string title);
    void CloseWindow(IntPtr hwnd);
    void SetBlockedPids(int[] pids);
    string? ReadAddressBar(IntPtr hwnd);
    RecycleFilesReply RecycleFiles(IReadOnlyList<string> paths);
    IReadOnlyList<DesktopWindow> Windows();
    int ForegroundPid { get; }
    IntPtr ForegroundHwnd { get; }
    void PauseStateChanged(PauseStateBody state);
}

/// <summary>Desktop work that only the signed-in session can do: list windows, read the address bar, swallow keys.</summary>
internal sealed class SessionAgent : IDisposable
{
    private readonly InputSwallowGate _swallow = new();
    private volatile int[] _blocked = Array.Empty<int>();
    private readonly HashSet<int> _ownPids = new() { Environment.ProcessId };

    /// <summary>Install the keyboard gate. Call on the UI thread, which has a message loop.</summary>
    public void Start() => _swallow.Install(ShouldSwallow);

    public void SetBlocked(int[] pids) => _blocked = pids ?? Array.Empty<int>();

    public static List<DesktopWindow> EnumerateWindows()
    {
        var list = new List<DesktopWindow>();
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
            list.Add(new DesktopWindow(window.ToInt64(), (int)pid, builder.ToString(), ReadVisibleText(window)));
            return true;
        }, IntPtr.Zero);
        return list;
    }

    /// <summary>
    /// Labels and buttons inside a window. Edit boxes are skipped so a typed password is never read.
    /// </summary>
    public static string ReadVisibleText(IntPtr window)
    {
        var parts = new List<string>();
        var length = 0;
        NativeMethods.EnumChildWindows(window, (child, _) =>
        {
            if (length >= 4000)
                return false;
            var className = new System.Text.StringBuilder(64);
            NativeMethods.GetClassName(child, className, className.Capacity);
            if (className.ToString().Equals("Edit", StringComparison.OrdinalIgnoreCase))
                return true;
            var textLength = NativeMethods.GetWindowTextLength(child);
            if (textLength <= 0)
                return true;
            var text = new System.Text.StringBuilder(textLength + 1);
            NativeMethods.GetWindowText(child, text, text.Capacity);
            var value = text.ToString().Trim();
            if (value.Length == 0)
                return true;
            parts.Add(value);
            length += value.Length + 1;
            return true;
        }, IntPtr.Zero);
        return string.Join("\n", parts);
    }

    public static (IntPtr Hwnd, int Pid) Foreground()
    {
        var window = NativeMethods.GetForegroundWindow();
        NativeMethods.GetWindowThreadProcessId(window, out var pid);
        return (window, (int)pid);
    }

    public static void Close(IntPtr hwnd)
    {
        if (hwnd != IntPtr.Zero)
            NativeMethods.SendMessage(hwnd, NativeMethods.WmClose, IntPtr.Zero, IntPtr.Zero);
    }

    private bool ShouldSwallow()
    {
        var (_, pid) = Foreground();
        if (_ownPids.Contains(pid))
            return false;
        return Array.IndexOf(_blocked, pid) >= 0;
    }

    public void Dispose() => _swallow.Dispose();
}

/// <summary>The portable build: the engine runs inside the tray process and shows its own windows.</summary>
internal sealed class LocalGuardUi : IGuardUi
{
    private readonly Control _ui;
    private readonly SessionAgent _agent;

    public LocalGuardUi(Control ui, SessionAgent agent)
    {
        _ui = ui;
        _agent = agent;
    }

    public event Action<string, string>? BalloonRequested;
    public event Action<string, string>? UndoOffered;
    public event Action<PauseStateBody>? PauseStateChanged;
    public event Action? ReviewsNeedShowing;

    public PromptAnswer Ask(PromptRequest request)
    {
        if (_ui.IsDisposed)
            return new PromptAnswer(request.FailureChoice, false, "The question could not be shown.");
        return _ui.InvokeRequired ? (PromptAnswer)_ui.Invoke(() => PromptForm.ShowPrompt(request))! : PromptForm.ShowPrompt(request);
    }

    public YesNoAnswer YesNo(string title, string details)
    {
        if (_ui.IsDisposed)
            return new YesNoAnswer(false, false, "The question could not be shown.");
        return _ui.InvokeRequired ? (YesNoAnswer)_ui.Invoke(() => YesNoGrok.Ask(title, details))! : YesNoGrok.Ask(title, details);
    }

    public void Notify(string title, string body)
    {
        if (!_ui.IsDisposed && _ui.IsHandleCreated)
            _ui.BeginInvoke(() => AlertForm.ShowAlert(title, body));
    }

    public void Balloon(string title, string body) => BalloonRequested?.Invoke(title, body);

    public void OfferUndo(string journalId, string title) => UndoOffered?.Invoke(journalId, title);

    public void CloseWindow(IntPtr hwnd) => SessionAgent.Close(hwnd);

    public void SetBlockedPids(int[] pids) => _agent.SetBlocked(pids);

    public string? ReadAddressBar(IntPtr hwnd) => AddressBarReader.TryRead(hwnd);

    public RecycleFilesReply RecycleFiles(IReadOnlyList<string> paths) => RecycleBin.Send(paths);

    public IReadOnlyList<DesktopWindow> Windows() => SessionAgent.EnumerateWindows();

    public int ForegroundPid => SessionAgent.Foreground().Pid;

    public IntPtr ForegroundHwnd => SessionAgent.Foreground().Hwnd;

    void IGuardUi.PauseStateChanged(PauseStateBody state) => PauseStateChanged?.Invoke(state);

    public void ReviewsChanged() => ReviewsNeedShowing?.Invoke();
}

/// <summary>What the tray's windows need from protection, whether it runs in the service or in this process.</summary>
internal interface IGuardControl
{
    UserConfig Config { get; }
    GuardStatus Status { get; }
    bool? TamperProtected { get; }
    IGuardMonitor Guards { get; }
    bool ProtectionRunning { get; }
    void UpdateCheckedPrograms(IReadOnlyList<string> paths);

    /// <summary>Undo an AI auto-vet decision: action "restore" (undo a block) or "block" (undo an allow).</summary>
    string OverrideAiDecision(string decisionId, string action);

    /// <summary>Everything Serve and Protect quarantined or blocked, plus Windows Defender's detections and questions still waiting for an answer.</summary>
    QuarantineListBody QuarantineList();

    /// <summary>Everything the Examination ("Surgery Room") window shows about one item.</summary>
    InspectionReport Inspect(InspectRequest request);

    /// <summary>Deletes the item's file without banning it.</summary>
    QuarantineActReply InspectDelete(string entryId);

    /// <summary>Asks Windows for a System Restore point. Runs in the elevated service when protection is installed.</summary>
    RestorePointReply CreateRestorePoint();

    /// <summary>Allow, allow this one time, or ban and delete. Defender restores need the threat names in <paramref name="confirmedThreats"/>.</summary>
    QuarantineActReply QuarantineAct(IReadOnlyList<string> ids, string action, IReadOnlyList<string>? confirmedThreats);

    /// <summary>"Undo this install?" questions nobody has answered yet.</summary>
    List<PendingUndoOffer> UndoWaiting();

    /// <summary>Blocked changes nobody has reviewed yet, including ones whose question timed out.</summary>
    List<BlockedReview> ReviewsWaiting();

    /// <summary>Answer an install question: <see cref="QuarantineActions.UndoInstall"/> or <see cref="QuarantineActions.KeepInstall"/>.</summary>
    QuarantineActReply UndoAnswer(string journalId, string action);
}

/// <summary>The guard-list and backup windows' view of the system guards.</summary>
internal interface IGuardMonitor
{
    IReadOnlyList<GuardItem>? Read(GuardKind kind);
    string StatusOf(GuardItem item);
    IReadOnlyList<GuardEventRecord> Events(GuardKind kind);
    void RestoreFromWindow(QuarantineRecord record);
    void RunOwnChange(GuardKind kind, Action change);
    void RequestRecoveryCheck();
}
