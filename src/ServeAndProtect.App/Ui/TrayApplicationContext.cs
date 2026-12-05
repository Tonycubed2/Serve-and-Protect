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
        menu.Items.Add("Backups", null, (_, _) => new BackupsForm(_guard.Guards).ShowDialog(_main));
        menu.Items.Add("Defender protection (folders, rules, Tamper Protection)", null, (_, _) => new DefenderProtectionForm(_guard).ShowDialog(_main));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("About", null, (_, _) => new AboutForm().ShowDialog(_main));
        menu.Items.Add("Uninstall", null, (_, _) => Uninstall());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit and turn Defender back on", null, (_, _) =>
        {
            _quitRequested = true;
            ExitThread();
        });
        return menu;
    }

    private void ShowBalloon(string title, string body)
    {
        if (_main.IsDisposed)
            return;
        _main.BeginInvoke(() =>
        {
            try
            {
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
        ExitThread();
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

    private void OnSessionEnding(object? sender, SessionEndingEventArgs e)
    {
        _quitRequested = true;
        try
        {
            _tray.Visible = false;
        }
        catch (Exception ex)
        {
            Log.Error(ex.Message);
        }

        _guard.Dispose();
    }

    private void ShowMain()
    {
        _main.Show();
        _main.WindowState = FormWindowState.Normal;
        _main.BringToFront();
    }

    protected override void ExitThreadCore()
    {
        _quitRequested = true;
        SystemEvents.SessionEnding -= OnSessionEnding;
        _tray.Visible = false;
        _tray.Dispose();
        _guard.Dispose();
        _main.Dispose();
        base.ExitThreadCore();
    }
}
