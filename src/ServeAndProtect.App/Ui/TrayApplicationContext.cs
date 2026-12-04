using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class TrayApplicationContext : ApplicationContext
{
    private readonly NotifyIcon _tray;
    private readonly MainForm _main;
    private readonly GuardEngine _guard;
    private readonly UserConfig _config;

    public TrayApplicationContext(UserConfig config)
    {
        _config = config;
        _main = new MainForm(config);
        _ = _main.Handle;
        _guard = new GuardEngine(config, _main);
        _main.Attach(_guard);
        _main.FormClosing += (_, _) => ExitThread();
        _tray = new NotifyIcon
        {
            Icon = Branding.CreateTrayIcon() ?? SystemIcons.Shield,
            Visible = true,
            Text = ProductText.Name,
        };
        _tray.ContextMenuStrip = BuildMenu();
        _tray.DoubleClick += (_, _) => ShowMain();
        _guard.Start();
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
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("About", null, (_, _) => new AboutForm().ShowDialog(_main));
        menu.Items.Add("Uninstall", null, (_, _) => Uninstall());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit and turn Defender back on", null, (_, _) => ExitThread());
        return menu;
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

        Program.RunUninstall(purge: false);
        ExitThread();
    }

    private void ShowMain()
    {
        _main.Show();
        _main.WindowState = FormWindowState.Normal;
        _main.BringToFront();
    }

    protected override void ExitThreadCore()
    {
        _tray.Visible = false;
        _tray.Dispose();
        _guard.Dispose();
        _main.Dispose();
        base.ExitThreadCore();
    }
}
