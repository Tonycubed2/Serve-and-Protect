using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>Check for updates: shows the newer version and its release notes; installs only when the user clicks.</summary>
internal sealed class UpdateForm : Form
{
    private readonly Label _status;
    private readonly TextBox _notes;
    private readonly Button _install;
    private UpdateOffer? _offer;

    private UpdateForm()
    {
        Theme.Style(this);
        Text = ProductText.Name + " — check for updates";
        ClientSize = new Size(680, 520);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        _status = new Label { Location = new Point(16, 16), Size = new Size(648, 48), ForeColor = Theme.Text, Text = "This is version " + Core.ProductVersion.Display + ". Checking GitHub…" };
        _notes = Theme.ReadOnlyDetails("", new Point(16, 72), new Size(648, 380));
        _install = Theme.Primary("Download and install");
        _install.Location = new Point(16, 468);
        _install.Enabled = false;
        _install.Click += async (_, _) => await InstallAsync();
        var close = Theme.Secondary("Close");
        close.Location = new Point(220, 468);
        close.Click += (_, _) => Close();
        Controls.Add(_status);
        Controls.Add(_notes);
        Controls.Add(_install);
        Controls.Add(close);
        Shown += async (_, _) => await CheckAsync();
    }

    public static void CheckAndShow(IWin32Window owner)
    {
        using var form = new UpdateForm();
        form.ShowDialog(owner);
    }

    private async Task CheckAsync()
    {
        try
        {
            _offer = await UpdateChecker.CheckAsync(CancellationToken.None);
            if (_offer is null)
            {
                _status.Text = "You have the newest version (" + Core.ProductVersion.Display + ").";
                return;
            }

            _status.Text = "Version " + _offer.Version + (_offer.Release.Prerelease ? " (pre-release)" : "") + " is available. You have " + Core.ProductVersion.Display
                + ". Installing keeps your settings; the service is stopped, updated and started again.";
            _notes.Text = (_offer.Release.Name + "\r\n\r\n" + _offer.Release.Notes).Replace("\r\n", "\n").Replace("\n", "\r\n");
            _install.Enabled = true;
        }
        catch (Exception ex)
        {
            _status.Text = "Could not check for updates: " + ex.Message;
        }
    }

    private async Task InstallAsync()
    {
        if (_offer is null)
            return;
        _install.Enabled = false;
        try
        {
            var progress = new Progress<string>(text => _status.Text = text);
            var path = await UpdateChecker.DownloadVerifiedAsync(_offer, progress, CancellationToken.None);
            _status.Text = "SHA-256 verified. Starting the installer (Windows asks for administrator permission)…";
            UpdateChecker.RunInstaller(path);
            Close();
        }
        catch (Exception ex)
        {
            _status.Text = ex.Message;
            _install.Enabled = true;
        }
    }
}
