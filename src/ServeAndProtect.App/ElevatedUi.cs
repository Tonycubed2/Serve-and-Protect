using ServeAndProtect.Core;
namespace ServeAndProtect;

/// <summary>
/// Opens a privileged window (Undo an install, Defender settings) in an elevated helper process
/// so the everyday tray can stay asInvoker.
/// </summary>
internal static class ElevatedUi
{
    public static int Run(string[] args)
    {
        if (!Elevation.IsAdministrator())
            return Elevation.RunSelfElevated(args) ?? 1;

        var kind = "";
        string? extra = null;
        for (var i = 0; i < args.Length; i++)
        {
            if (!args[i].Equals("--elevated-ui", StringComparison.OrdinalIgnoreCase) || i + 1 >= args.Length)
                continue;
            kind = args[i + 1];
            if (i + 2 < args.Length && !args[i + 2].StartsWith('-'))
                extra = args[i + 2];
            break;
        }

        try
        {
            if (kind.Equals("undo", StringComparison.OrdinalIgnoreCase))
            {
                using var form = new JournalForm(extra);
                form.ShowDialog();
                return 0;
            }

            if (kind.Equals("defender", StringComparison.OrdinalIgnoreCase))
            {
                var config = UserConfig.Load();
                using var host = new HiddenHost();
                _ = host.Handle;
                var agent = new SessionAgent();
                if (!DefenderSafetyNet.ServiceInstalled())
                {
                    MessageBox.Show(
                        "Open Defender protection from the Serve and Protect tray icon.",
                        ProductText.Name);
                    return 1;
                }

                var client = new ServiceClient(host, agent, config);
                client.Start();
                try
                {
                    if (!client.WaitUntilConnected(TimeSpan.FromSeconds(10)))
                    {
                        MessageBox.Show(
                            "The Serve and Protect service is not running, so Defender settings cannot be changed from this window. Start protection from the tray, then try again.",
                            ProductText.Name);
                        return 1;
                    }

                    using var form = new DefenderProtectionForm(client);
                    form.ShowDialog();
                    return 0;
                }
                finally
                {
                    client.Dispose();
                    agent.Dispose();
                    host.Dispose();
                }
            }

            if (kind.Equals("restore-point", StringComparison.OrdinalIgnoreCase))
            {
                var result = WindowsCommand.PowerShell(BackupReminder.CreateRestorePointScript);
                var text = result.Code == 0
                    ? "Windows accepted the request. If a restore point was already made in the last 24 hours, Windows skips the new one."
                    : "Windows did not create a restore point. " + result.StdErr.Trim();
                MessageBox.Show(text, ProductText.Name);
                return result.Code == 0 ? 0 : 1;
            }

            MessageBox.Show("Unknown elevated window: " + kind, ProductText.Name);
            return 1;
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, ProductText.Name, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    public static void Open(IWin32Window? owner, params string[] args)
    {
        try
        {
            // UAC prompt; do not block the tray's UI thread on the helper process.
            _ = Task.Run(() => Elevation.RunSelfElevated(args));
        }
        catch (Exception ex)
        {
            MessageBox.Show(owner, ex.Message, ProductText.Name, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private sealed class HiddenHost : Form
    {
        public HiddenHost()
        {
            ShowInTaskbar = false;
            Opacity = 0;
            FormBorderStyle = FormBorderStyle.None;
            Size = new Size(1, 1);
        }
    }
}
