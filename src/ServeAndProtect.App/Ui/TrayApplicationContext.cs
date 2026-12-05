using Microsoft.Win32;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class TrayApplicationContext : ApplicationContext
{
    private readonly NotifyIcon _tray;
    private readonly MainForm _main;
    private readonly GuardEngine _guard;
    private readonly UserConfig _config;
    private bool _quitRequested;
    private int _exiting;
    private string? _undoOfferId;

    public TrayApplicationContext(UserConfig config)
    {
        _config = config;
        _main = new MainForm(config);
        _ = _main.Handle;
        _guard = new GuardEngine(config, _main);
        _main.Attach(_guard);
        _main.FormClosing += OnMainClosing;
        SystemEvents.SessionEnding += OnSessionEnding;
        _tray = new NotifyIcon
        {
            Icon = Branding.CreateTrayIcon() ?? SystemIcons.Shield,
            Visible = true,
            Text = ProductText.Name,
        };
        _tray.ContextMenuStrip = BuildMenu();
        _tray.DoubleClick += (_, _) => ShowMain();
        _guard.BalloonRequested += ShowBalloon;
        _guard.UndoOffered += ShowUndoOffer;
        _tray.BalloonTipClicked += (_, _) =>
        {
            var id = _undoOfferId;
            _undoOfferId = null;
            if (id is not null)
                OpenUndo(id);
        };
        if (SetupIniStore.ProtectionMayStart(_config))
            _guard.Start();
        else
            Log.Info("Setup is not finished, so protection was not started.");
        ShowMain();
    }

    private ContextMenuStrip BuildMenu()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("Open", null, (_, _) => ShowMain());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Alert email and provider", null, (_, _) => new MailSettingsForm(_config).ShowDialog(_main));
        menu.Items.Add("Programs that pause Defender", null, (_, _) => EditPrograms());
        menu.Items.Add("AI accounts", null, (_, _) => new AiAccountsForm().ShowDialog(_main));
        menu.Items.Add("Scheduled tasks", null, (_, _) => new ScheduledTasksForm().ShowDialog(_main));
        menu.Items.Add(GuardMenu.Build(_main, _guard));
        menu.Items.Add("Undo an install…", null, (_, _) => OpenUndo(null));
        menu.Items.Add("Backups", null, (_, _) => new BackupsForm(_guard.Guards).ShowDialog(_main));
        menu.Items.Add("Defender protection (folders, rules, Tamper Protection)", null, (_, _) => new DefenderProtectionForm(_guard).ShowDialog(_main));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("About", null, (_, _) => new AboutForm().ShowDialog(_main));
        menu.Items.Add("Uninstall", null, (_, _) => Uninstall());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit and turn Defender back on", null, (_, _) => RequestExit());
        return menu;
    }

    private void OpenUndo(string? journalId)
    {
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

    /// <summary>Malware or encryption was caught during an install. Clicking the notice opens that install with Undo.</summary>
    private void ShowUndoOffer(string journalId, string title)
    {
        if (_main.IsDisposed)
            return;
        _main.BeginInvoke(() =>
        {
            try
            {
                _undoOfferId = journalId;
                _tray.ShowBalloonTip(15000, ProductText.Name + ": Undo this install?", title + " while a program was installing. Click here to undo this install and put the original files back.", ToolTipIcon.Warning);
            }
            catch (Exception ex)
            {
                Log.Error("Undo notice failed. " + ex.Message);
            }
        });
    }

    private void ShowBalloon(string title, string body)
    {
        if (_main.IsDisposed)
            return;
        _main.BeginInvoke(() =>
        {
            try
            {
                _undoOfferId = null;
                var text = body.Replace("\r\n", " ", StringComparison.Ordinal);
                if (text.Length > 250)
                    text = text[..247] + "…";
                _tray.ShowBalloonTip(6000, ProductText.Name + ": " + title, text, ToolTipIcon.Warning);
            }
            catch (Exception ex)
            {
                Log.Error("Tray notice failed. " + ex.Message);
            }
        });
    }

    private void EditPrograms()
    {
        var selected = ProgramPickerForm.Pick(_main, _config.CheckedExecutables);
        if (selected is null)
            return;
        _guard.UpdateCheckedPrograms(selected);
        _config.CheckedExecutables = selected.ToList();
    }

    private void Uninstall()
    {
        if (MessageBox.Show(
                "Remove startup tasks and turn Defender real-time protection on?",
                ProductText.Name,
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning) != DialogResult.Yes)
        {
            return;
        }

        _quitRequested = true;
        Program.RunUninstall(purge: false);
        RequestExit();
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
        Log.Info("Exit requested");
        try
        {
            UserExitMarker.Write();
        }
        catch (Exception ex)
        {
            Log.Error("The user-exited marker could not be written. " + ex.Message);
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
                _guard.Dispose();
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

    private void ShowMain()
    {
        _main.Show();
        _main.WindowState = FormWindowState.Normal;
        _main.BringToFront();
    }

    protected override void ExitThreadCore()
    {
        SystemEvents.SessionEnding -= OnSessionEnding;
        if (Interlocked.Exchange(ref _exiting, 1) == 0)
        {
            // ExitThread was called from somewhere other than RequestExit.
            _quitRequested = true;
            try { UserExitMarker.Write(); } catch (Exception ex) { Log.Error(ex); }
            try { _tray.Visible = false; } catch { }
            try { _guard.Dispose(); } catch (Exception ex) { Log.Error(ex); }
            try { _tray.Dispose(); } catch { }
            try { if (!_main.IsDisposed) _main.Dispose(); } catch { }
            Log.Info("Exit complete");
        }

        base.ExitThreadCore();
    }
}
