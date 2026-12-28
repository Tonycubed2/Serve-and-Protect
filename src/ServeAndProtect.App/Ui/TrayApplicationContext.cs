using Microsoft.Win32;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class TrayApplicationContext : ApplicationContext
{
    private readonly NotifyIcon _tray;
    private readonly MainForm _main;
    private readonly IGuardControl _guard;
    private readonly GuardEngine? _localEngine;
    private readonly ServiceClient? _client;
    private readonly SessionAgent _agent = new();
    private readonly UserConfig _config;
    private readonly bool _remote;
    private ToolStripMenuItem? _statusItem;
    private bool _quitRequested;
    private int _exiting;
    private string? _undoOfferId;
    private (string Title, string Body)? _lastNotice;
    private ToolStripMenuItem? _waitingItem;
    private readonly HashSet<string> _offersShown = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, UndoOfferForm> _offerForms = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, BlockedReviewForm> _reviewForms = new(StringComparer.OrdinalIgnoreCase);
    private Icon? _trayIcon;
    private TrayIconKind _iconKind = TrayIconKind.Normal;

    /// <param name="remote">True when the Serve and Protect service runs the protection; the tray is then only the
    /// icon, windows and prompts. False is portable mode: the guard runs inside this process as before.</param>
    public TrayApplicationContext(UserConfig config, bool remote)
    {
        _config = config;
        _remote = remote;
        _main = new MainForm(config);
        _ = _main.Handle;
        if (remote)
        {
            _client = new ServiceClient(_main, _agent, config);
            _client.BalloonRequested += ShowBalloon;
            _client.UndoOffered += ShowUndoOffer;
            _client.PauseStateChanged += state => ApplyPauseState(state);
            _client.ReviewsNeedShowing += () => _main.BeginInvoke(() => ShowPendingReviews(forceDialogs: true));
            _client.ConnectionChanged += connected => _main.BeginInvoke(() =>
            {
                UpdateStatusItem();
                if (!connected)
                    ApplyPauseState(new PauseStateBody(false, false, new List<string>()));
                else
                {
                    CheckWaitingQuestions(showDialogs: true);
                    ShowPendingReviews(forceDialogs: true);
                }
            });
            _guard = _client;
        }
        else
        {
            var local = new LocalGuardUi(_main, _agent);
            local.BalloonRequested += ShowBalloon;
            local.UndoOffered += ShowUndoOffer;
            local.PauseStateChanged += ApplyPauseState;
            local.ReviewsNeedShowing += () => _main.BeginInvoke(() => ShowPendingReviews(forceDialogs: true));
            _localEngine = new GuardEngine(config, local);
            _guard = _localEngine;
        }

        _main.Attach(_guard);
        _main.OpenUpdates = () => UpdateForm.CheckAndShow(_main, _client);
        _main.AttentionRequested = () => ShowPendingReviews(forceDialogs: true);
        AlertForm.Guard = _guard;
        AiAskBar.Monitor = () => _guard.Guards;
        _main.FormClosing += OnMainClosing;
        SystemEvents.SessionEnding += OnSessionEnding;
        try
        {
            SystemEvents.SessionSwitch += OnSessionSwitch;
        }
        catch (Exception ex)
        {
            Log.Info("Lock and unlock notices are not available. " + ex.Message);
        }
        _tray = new NotifyIcon
        {
            Visible = true,
        };
        ApplyPauseState(_remote
            ? new PauseStateBody(false, false, new List<string>())
            : new PauseStateBody(SetupIniStore.ProtectionMayStart(_config), false, new List<string>()));
        _tray.ContextMenuStrip = BuildMenu();
        _tray.DoubleClick += (_, _) => ShowMain();
        _tray.BalloonTipClicked += (_, _) =>
        {
            var id = _undoOfferId;
            _undoOfferId = null;
            if (id is not null)
                OpenUndo(id);
            else if (_lastNotice is { } notice)
                ExaminationForm.Open(null, _guard, new InspectRequest(null, notice.Title, notice.Body, null, null));
        };
        _agent.Start();
        if (_client is not null)
        {
            _client.Start();
        }
        else if (SetupIniStore.ProtectionMayStart(_config))
        {
            _localEngine!.Start();
        }
        else
        {
            Log.Info("Setup is not finished, so protection was not started.");
        }

        if (_remote)
        {
            // The service checks GitHub on the user's schedule and installs silently unless a game is running.
        }
        else
        {
            UpdateChecker.StartPortable();
        }

        ShowMain();
    }

    private void ApplyPauseState(PauseStateBody state)
    {
        void Apply()
        {
            var kind = TrayIconAppearance.Kind(state);
            var tip = TrayIconAppearance.Tooltip(ProductText.Name, state, Core.ProductVersion.Display);
            try
            {
                _tray.Text = tip;
            }
            catch (Exception ex)
            {
                Log.Error("The tray tooltip could not be set. " + ex.Message);
            }

            if (kind == _iconKind && _tray.Icon is not null)
                return;
            var next = Branding.CreateTrayIcon(kind) ?? SystemIcons.Shield;
            var previous = _trayIcon;
            _tray.Icon = next;
            _trayIcon = next;
            _iconKind = kind;
            if (previous is not null && !ReferenceEquals(previous, next) && previous != SystemIcons.Shield)
            {
                try { previous.Dispose(); } catch { }
            }
        }

        if (_main.IsDisposed)
            return;
        if (_main.InvokeRequired)
            _main.BeginInvoke(Apply);
        else
            Apply();
    }

    private void UpdateStatusItem()
    {
        if (_statusItem is null)
            return;
        _statusItem.Text = _remote
            ? (_client?.Connected == true ? "Protection runs as a Windows service" : "Waiting for the Serve and Protect service…")
            : "Portable mode: protection runs while this icon is open";
    }

    private ContextMenuStrip BuildMenu()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add(new ToolStripMenuItem(ProductText.Name + " " + Core.ProductVersion.Display) { Enabled = false });
        _statusItem = new ToolStripMenuItem("") { Enabled = false };
        UpdateStatusItem();
        menu.Items.Add(_statusItem);
        menu.Items.Add("Open", null, (_, _) => ShowMain());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Alert email and provider", null, (_, _) => new MailSettingsForm(_config).ShowDialog(_main));
        menu.Items.Add("Programs that pause Defender", null, (_, _) => EditPrograms());
        menu.Items.Add("Ask AI…", null, (_, _) => AiAskBar.ShowChat(_main));
        menu.Items.Add("AI accounts", null, (_, _) => new AiAccountsForm().ShowDialog(_main));
        menu.Items.Add("Scheduled tasks", null, (_, _) => new ScheduledTasksForm().ShowDialog(_main));
        menu.Items.Add(GuardMenu.Build(_main, _guard));
        var ai = new ToolStripMenuItem("AI auto-vet");
        foreach (var item in GuardMenu.AiItems(_main, _guard))
            ai.DropDownItems.Add(item);
        menu.Items.Add(ai);
        menu.Items.Add("Undo an install…", null, (_, _) => OpenUndo(null));
        menu.Items.Add("Quarantine (allow or ban)…", null, (_, _) => QuarantineForm.ShowFor(_main, _guard));
        _waitingItem = new ToolStripMenuItem("Questions waiting for you…") { Visible = false };
        _waitingItem.Click += (_, _) => CheckWaitingQuestions(showDialogs: true, force: true);
        menu.Items.Add(_waitingItem);
        menu.Opening += (_, _) => CheckWaitingQuestions(showDialogs: false);
        menu.Items.Add("Backups", null, (_, _) => new BackupsForm(_guard).ShowDialog(_main));
        menu.Items.Add("Defender protection (folders, rules, Tamper Protection)", null, (_, _) => OpenDefender());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Updates…", null, (_, _) => UpdateForm.CheckAndShow(_main, _client));
        menu.Items.Add("About", null, (_, _) => new AboutForm().ShowDialog(_main));
        menu.Items.Add("Uninstall…", null, (_, _) => Uninstall());
        menu.Items.Add(new ToolStripSeparator());
        if (_remote)
        {
            var protection = new ToolStripMenuItem("Stop protection (administrator)…");
            menu.Opening += (_, _) =>
            {
                var running = DefenderSafetyNet.ServiceStatus() is System.ServiceProcess.ServiceControllerStatus.Running;
                protection.Text = running ? "Stop protection (administrator)…" : "Start protection";
            };
            protection.Click += (_, _) => ToggleService();
            menu.Items.Add(protection);
            menu.Items.Add("Close tray icon (protection keeps running)", null, (_, _) => RequestExit());
        }
        else
        {
            menu.Items.Add("Exit and turn Defender back on", null, (_, _) => RequestExit());
        }

        return menu;
    }

    private void OpenDefender()
    {
        if (!Elevation.IsAdministrator())
        {
            ElevatedUi.Open(_main, "--elevated-ui", "defender");
            return;
        }

        new DefenderProtectionForm(_guard).ShowDialog(_main);
    }

    private void OpenUndo(string? journalId)
    {
        if (!Elevation.IsAdministrator())
        {
            if (string.IsNullOrWhiteSpace(journalId))
                ElevatedUi.Open(_main, "--elevated-ui", "undo");
            else
                ElevatedUi.Open(_main, "--elevated-ui", "undo", journalId);
            return;
        }

        try
        {
            var form = new JournalForm(journalId);
            form.Show(_main);
            form.Activate();
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }
    }

    /// <summary>
    /// Something was found while a program installed. This opens a real question with buttons (Undo the install, Keep it,
    /// Show details). The question is also written down by the service, so closing the window does not lose it.
    /// </summary>
    private void ShowUndoOffer(string journalId, string title)
    {
        if (_main.IsDisposed)
            return;
        _main.BeginInvoke(() =>
        {
            try
            {
                CheckWaitingQuestions(showDialogs: true, force: false, hint: journalId);
            }
            catch (Exception ex)
            {
                Log.Error("Undo question failed. " + ex.Message);
                try
                {
                    _undoOfferId = journalId;
                    ShowBalloon("Undo this install? " + title, "Something was found while a program was installing. Open Quarantine to undo the install or keep it.");
                }
                catch
                {
                    // The question is still waiting in the Quarantine window.
                }
            }
        });
    }

    /// <summary>
    /// Asks the service which install questions still wait. Each one not yet shown in this run gets its window
    /// (all of them with <paramref name="force"/>), and the menu shows how many wait.
    /// </summary>
    private void CheckWaitingQuestions(bool showDialogs, bool force = false, string? hint = null)
    {
        if (_main.IsDisposed)
            return;
        _ = Task.Run(() =>
        {
            List<PendingUndoOffer> waiting;
            try
            {
                waiting = _guard.UndoWaiting();
            }
            catch (Exception ex)
            {
                Log.Info("The waiting install questions could not be read. " + ex.Message);
                return;
            }

            if (_main.IsDisposed)
                return;
            _main.BeginInvoke(() =>
            {
                if (_waitingItem is not null)
                {
                    _waitingItem.Visible = waiting.Count > 0;
                    _waitingItem.Text = "Questions waiting for you (" + waiting.Count + ")…";
                }

                if (!showDialogs)
                    return;
                foreach (var offer in waiting)
                {
                    if (_offerForms.TryGetValue(offer.JournalId, out var open) && !open.IsDisposed)
                    {
                        if (force || offer.JournalId.Equals(hint, StringComparison.OrdinalIgnoreCase))
                            open.Activate();
                        continue;
                    }

                    if (!force && !offer.JournalId.Equals(hint, StringComparison.OrdinalIgnoreCase) && !_offersShown.Add(offer.JournalId))
                        continue;
                    _offersShown.Add(offer.JournalId);
                    var form = new UndoOfferForm(_guard, offer);
                    _offerForms[offer.JournalId] = form;
                    form.FormClosed += (_, _) =>
                    {
                        _offerForms.Remove(offer.JournalId);
                        CheckWaitingQuestions(showDialogs: false);
                    };
                    form.Show();
                    form.Activate();
                }
            });
        });
    }

    /// <summary>
    /// A notice. It is shown as a window in the corner of the screen with buttons (Open Quarantine, Check for updates, Dismiss),
    /// not as a plain tray balloon, which cannot have buttons.
    /// </summary>
    private void ShowBalloon(string title, string body)
    {
        if (_main.IsDisposed)
            return;
        _main.BeginInvoke(() =>
        {
            try
            {
                _undoOfferId = null;
                _lastNotice = (title, body);
                ToastForm.Show(title, body,
                    () => QuarantineForm.ShowFor(_main, _guard),
                    () => UpdateForm.CheckAndShow(_main, _client),
                    (noticeTitle, noticeBody) => ExaminationForm.Open(null, _guard, new InspectRequest(null, noticeTitle, noticeBody, null, null)),
                    BackupReminder.IsNotice(title, body) ? () => _ = CreateRestorePointFromNoticeAsync() : null);
            }
            catch (Exception ex)
            {
                Log.Error("Notice failed. " + ex.Message);
            }
        });
    }

    private async Task CreateRestorePointFromNoticeAsync()
    {
        try
        {
            var reply = await RestorePointPrompt.CreateAsync(_guard);
            if (!_main.IsDisposed)
                RestorePointPrompt.ShowResult(_main, reply);
        }
        catch (Exception ex)
        {
            Log.Error("Creating a restore point from the backup reminder failed. " + ex.Message);
            if (!_main.IsDisposed)
                MessageBox.Show(_main, "That did not work: " + ex.Message, ProductText.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void EditPrograms()
    {
        var selected = ProgramPickerForm.Pick(_main, _config.CheckedExecutables);
        if (selected is null)
            return;
        _guard.UpdateCheckedPrograms(selected);
        _config.CheckedExecutables = selected.ToList();
    }

    private void ToggleService()
    {
        var running = DefenderSafetyNet.ServiceStatus() is System.ServiceProcess.ServiceControllerStatus.Running;
        if (running)
        {
            if (MessageBox.Show(_main,
                    "Stop Serve and Protect protection until you start it again or Windows restarts?\r\n\r\nMicrosoft Defender real-time protection is turned back on.",
                    ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return;
        }

        var result = ServiceOps.SetRunning(!running);
        ShowBalloon(running ? "Protection stopped" : "Protection started", result);
        UpdateStatusItem();
    }

    private void Uninstall()
    {
        if (Uninstaller.Launch(_main))
        {
            _quitRequested = true;
            RequestExit();
        }
    }

    private void OnMainClosing(object? sender, FormClosingEventArgs e)
    {
        var reason = e.CloseReason == CloseReason.WindowsShutDown
            ? AppCloseReason.WindowsShutdown
            : _quitRequested ? AppCloseReason.ExitMenu : AppCloseReason.UserClosedWindow;
        if (!ScheduledTaskGuard.ShouldKeepRunning(reason))
            return;

        e.Cancel = true;
        _main.Hide();
        try
        {
            _tray.ShowBalloonTip(3000, ProductText.Name, "Still running in the tray. Right-click the shield to open it or quit.", ToolTipIcon.Info);
        }
        catch (Exception ex)
        {
            Log.Error("Tray notice failed. " + ex.Message);
        }
    }

    private void RequestExit()
    {
        if (Interlocked.Exchange(ref _exiting, 1) == 1)
            return;
        _quitRequested = true;
        Log.Info(_remote ? "Close tray icon requested; the service keeps protecting." : "Exit requested");
        if (!_remote)
        {
            // Portable mode: Exit stops protection, so the watchdog must not treat it as a crash.
            try
            {
                UserExitMarker.Write();
            }
            catch (Exception ex)
            {
                Log.Error("The user-exited marker could not be written. " + ex.Message);
            }
        }

        try
        {
            _tray.ContextMenuStrip?.Close();
        }
        catch
        {
            // The menu may already have closed.
        }

        try
        {
            _tray.Visible = false;
        }
        catch (Exception ex)
        {
            Log.Error(ex.Message);
        }

        _ = Task.Run(() =>
        {
            Thread.Sleep(AppExitPolicy.ShutdownTimeout);
            Environment.Exit(0);
        });

        // Leave the context-menu click first. Disposing the icon or blocking the UI thread
        // here used to hide the icon and leave the process running.
        if (_main.IsHandleCreated && !_main.IsDisposed)
            _main.BeginInvoke(ShutdownAndQuit);
        else
            ShutdownAndQuit();
    }

    private void ShutdownAndQuit()
    {
        var dispose = Task.Run(() =>
        {
            try
            {
                _localEngine?.Dispose();
                _client?.Dispose();
                _agent.Dispose();
            }
            catch (Exception ex)
            {
                Log.Error(ex);
            }
        });
        if (!dispose.Wait(AppExitPolicy.ShutdownTimeout))
            Log.Error("Exit did not finish within " + (int)AppExitPolicy.ShutdownTimeout.TotalSeconds + " seconds.");

        try
        {
            _tray.Visible = false;
            _tray.Dispose();
        }
        catch (Exception ex)
        {
            Log.Error(ex.Message);
        }

        try
        {
            if (!_main.IsDisposed)
            {
                _main.FormClosing -= OnMainClosing;
                _main.Close();
                _main.Dispose();
            }
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }

        Log.Info("Exit complete");
        try
        {
            Application.Exit();
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }

        try
        {
            ExitThread();
        }
        catch
        {
            Environment.Exit(0);
        }
    }

    private void OnSessionEnding(object? sender, SessionEndingEventArgs e)
    {
        RequestExit();
    }

    private void OnSessionSwitch(object? sender, SessionSwitchEventArgs e)
    {
        if (e.Reason is not (SessionSwitchReason.SessionUnlock or SessionSwitchReason.SessionLogon))
            return;
        if (_main.IsDisposed)
            return;
        _main.BeginInvoke(() => ShowPendingReviews(forceDialogs: true));
    }

    /// <summary>
    /// Missed blocks (a prompt that timed out, a locked PC, or a window closed without a choice) are shown
    /// again when the app opens, when the tray reconnects, and when the session unlocks. Closing the window
    /// does not clear them.
    /// </summary>
    private void ShowPendingReviews(bool forceDialogs)
    {
        if (_main.IsDisposed)
            return;
        _ = Task.Run(() =>
        {
            List<BlockedReview> waiting;
            try
            {
                waiting = _guard.ReviewsWaiting();
            }
            catch (Exception ex)
            {
                Log.Info("The blocked changes still waiting could not be read. " + ex.Message);
                return;
            }

            if (_main.IsDisposed)
                return;
            _main.BeginInvoke(() =>
            {
                try
                {
                    _main.SetAttention(waiting.Count, waiting.FirstOrDefault()?.Headline);
                    if (!forceDialogs)
                        return;
                    var openIds = waiting.Select(review => review.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    foreach (var id in _reviewForms.Keys.Where(id => !openIds.Contains(id)).ToArray())
                    {
                        if (_reviewForms.TryGetValue(id, out var stale) && !stale.IsDisposed)
                            stale.Close();
                    }

                    foreach (var review in waiting)
                    {
                        if (review.Outcome == BlockedReviewOutcome.Waiting && PromptForm.Activate(review.Title))
                            continue;
                        if (review.Outcome != BlockedReviewOutcome.Waiting)
                            PromptForm.Expire(review.Title);
                        if (_reviewForms.TryGetValue(review.Id, out var open) && !open.IsDisposed)
                        {
                            open.Activate();
                            continue;
                        }

                        var form = new BlockedReviewForm(_guard, review);
                        _reviewForms[review.Id] = form;
                        form.FormClosed += (_, _) => _reviewForms.Remove(review.Id);
                        form.Show();
                        form.Activate();
                    }
                }
                catch (Exception ex)
                {
                    Log.Error("A missed block could not be shown. " + ex.Message);
                }
            });
        });
    }

    private void ShowMain()
    {
        _main.Show();
        _main.WindowState = FormWindowState.Normal;
        _main.BringToFront();
        ShowPendingReviews(forceDialogs: true);
    }

    protected override void ExitThreadCore()
    {
        SystemEvents.SessionEnding -= OnSessionEnding;
        try { SystemEvents.SessionSwitch -= OnSessionSwitch; } catch { }
        if (Interlocked.Exchange(ref _exiting, 1) == 0)
        {
            // ExitThread was called from somewhere other than RequestExit.
            _quitRequested = true;
            if (!_remote)
            {
                try { UserExitMarker.Write(); } catch (Exception ex) { Log.Error(ex); }
            }

            try { _tray.Visible = false; } catch { }
            try { _localEngine?.Dispose(); _client?.Dispose(); _agent.Dispose(); } catch (Exception ex) { Log.Error(ex); }
            try { _tray.Dispose(); } catch { }
            try { if (!_main.IsDisposed) _main.Dispose(); } catch { }
            Log.Info("Exit complete");
        }

        base.ExitThreadCore();
    }
}
