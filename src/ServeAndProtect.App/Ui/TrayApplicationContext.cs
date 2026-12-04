using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class TrayApplicationContext : ApplicationContext
{
    private readonly NotifyIcon _tray;
    private readonly MainForm _main;
    private readonly GuardEngine _guard;

    public TrayApplicationContext(UserConfig config)
    {
        _main = new MainForm(config);
        _ = _main.Handle;
        _guard = new GuardEngine(config, _main);
        _main.Attach(_guard);
        _main.FormClosing += (_, _) => ExitThread();
        _tray = new NotifyIcon
        {
            Icon = SystemIcons.Shield,
            Visible = true,
            Text = ProductText.Name,
        };
        var menu = new ContextMenuStrip();
        menu.Items.Add("Open", null, (_, _) => ShowMain());
        menu.Items.Add("Exit and turn Defender back on", null, (_, _) => ExitThread());
        _tray.ContextMenuStrip = menu;
        _tray.DoubleClick += (_, _) => ShowMain();
        _guard.Start();
        ShowMain();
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
