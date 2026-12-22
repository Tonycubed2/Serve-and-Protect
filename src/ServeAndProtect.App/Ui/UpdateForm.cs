using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>Check for updates: shows status, the newer version and its notes, and the auto-update switch.</summary>
internal sealed class UpdateForm : Form
{
    private readonly Label _status;
    private readonly TextBox _notes;
    private readonly Button _install;
    private readonly Button _check;
    private readonly CheckBox _auto;
    private readonly ServiceClient? _client;
    private UpdateOffer? _offer;
    private UpdateStatus _last = new();
    private bool _loading;

    private UpdateForm(ServiceClient? client)
    {
        _client = client;
        Theme.Style(this);
        Text = ProductText.Name + " — check for updates";
        ClientSize = new Size(680, 560);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        _status = new Label { Location = new Point(16, 16), Size = new Size(648, 64), ForeColor = Theme.Text, Text = "This is version " + Core.ProductVersion.Display + ". Checking GitHub…" };
        _auto = new CheckBox
        {
            Text = "Install updates automatically in the background (every hour)",
            Location = new Point(16, 84),
            Size = new Size(648, 24),
            ForeColor = Theme.Text,
            Checked = SetupIniStore.Load().AutoUpdate,
        };
        _auto.CheckedChanged += (_, _) => SaveAuto();
        _notes = Theme.ReadOnlyDetails("", new Point(16, 116), new Size(648, 372));
        _install = Theme.Primary("Download and install");
        _install.Location = new Point(16, 508);
        _install.Enabled = false;
        _install.Click += async (_, _) => await InstallAsync();
        _check = Theme.Secondary("Check now");
        _check.Location = new Point(220, 508);
        _check.Click += async (_, _) => await CheckAsync();
        var close = Theme.Secondary("Close");
        close.Location = new Point(340, 508);
        close.Click += (_, _) => Close();
        Controls.Add(_status);
        Controls.Add(_auto);
        Controls.Add(_notes);
        Controls.Add(_install);
        Controls.Add(_check);
        Controls.Add(close);
        Shown += async (_, _) => await CheckAsync();
    }

    public static void CheckAndShow(IWin32Window owner, ServiceClient? client = null)
    {
        using var form = new UpdateForm(client);
        form.ShowDialog(owner);
    }

    private void SaveAuto()
    {
        if (_loading)
            return;
        try
        {
            if (_client?.Connected == true)
                _last = _client.SetAutoUpdate(_auto.Checked);
            else
            {
                var ini = SetupIniStore.Load();
                ini.AutoUpdate = _auto.Checked;
                SetupIniStore.Save(ini);
            }
        }
        catch (Exception ex)
        {
            _status.Text = "Could not save the auto-update setting: " + ex.Message;
        }
    }

    private async Task CheckAsync()
    {
        _check.Enabled = false;
        try
        {
            if (_client?.Connected == true)
            {
                _last = await Task.Run(() => _client.CheckForUpdates(force: true, installIfNewer: false)).ConfigureAwait(true);
                ShowStatus(_last);
                if (_last.UpdateAvailable && AppVersion.TryParse(_last.LatestVersion, out var version))
                {
                    _offer = new UpdateOffer(
                        new ReleaseInfo("v" + version, _last.ReleaseName ?? version.ToString(), _last.ReleaseNotes ?? "", _last.Prerelease, false, null, Array.Empty<ReleaseAsset>(), ""),
                        version,
                        new ReleaseAsset(SilentInstallPlan.InstallerFileName(version.ToString()), "", 0, null),
                        null);
                    _install.Enabled = true;
                    _install.Text = _auto.Checked ? "Install now" : "Download and install";
                }
                else
                {
                    _offer = null;
                    _install.Enabled = false;
                }

                return;
            }

            _offer = await UpdateChecker.CheckAsync(CancellationToken.None);
            var local = BackgroundUpdater.CurrentStatus();
            if (_offer is null)
            {
                _status.Text = "You have the newest version (" + Core.ProductVersion.Display + "). Last check: " + (local.LastCheck?.ToLocalTime().ToString("g") ?? "just now") + ".";
                _notes.Text = local.Summary();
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
        finally
        {
            _check.Enabled = true;
        }
    }

    private void ShowStatus(UpdateStatus status)
    {
        _status.Text = status.Summary();
        _loading = true;
        _auto.Checked = status.AutoUpdate;
        _loading = false;
        if (!string.IsNullOrWhiteSpace(status.ReleaseNotes) || !string.IsNullOrWhiteSpace(status.ReleaseName))
            _notes.Text = ((status.ReleaseName ?? "") + "\r\n\r\n" + (status.ReleaseNotes ?? "")).Replace("\r\n", "\n").Replace("\n", "\r\n");
        else
            _notes.Text = status.Summary();
    }

    private async Task InstallAsync()
    {
        _install.Enabled = false;
        try
        {
            if (_client?.Connected == true)
            {
                _status.Text = "The service is downloading, verifying and installing the update…";
                _last = await Task.Run(() => _client.CheckForUpdates(force: true, installIfNewer: true)).ConfigureAwait(true);
                ShowStatus(_last);
                if (!string.IsNullOrWhiteSpace(_last.LastError))
                    _install.Enabled = true;
                return;
            }

            if (_offer is null)
                return;
            var progress = new Progress<string>(text => _status.Text = text);
            var path = await UpdateChecker.DownloadVerifiedAsync(_offer, progress, CancellationToken.None);
            _status.Text = "SHA-256 verified. Starting the installer…";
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
