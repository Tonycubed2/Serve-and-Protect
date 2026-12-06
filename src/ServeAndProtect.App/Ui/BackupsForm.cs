using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>Backups page: last restore point, File History, recovery state, and a restore-point button.</summary>
internal sealed class BackupsForm : Form
{
    private readonly IGuardMonitor _monitor;
    private readonly Label _restore = new();
    private readonly Label _history = new();
    private readonly Label _recovery = new();
    private readonly Label _snapshots = new();
    private readonly Label _status = new();

    public BackupsForm(IGuardMonitor monitor)
    {
        _monitor = monitor;
        Theme.Style(this);
        Text = "Backups";
        ClientSize = new Size(760, 510);
        var title = Theme.Heading("Backups");
        title.Location = new Point(16, 12);
        var intro = Theme.Body("Restore points help undo a bad install. They are not a backup: ransomware that gets administrator rights can delete them. "
            + "Keep a copy of important files on an external drive you unplug afterwards, or in a cloud service with version history. "
            + "Serve and Protect reminds you every week.");
        intro.Location = new Point(16, 56);
        intro.Size = new Size(720, 72);
        var card = new Panel { BackColor = Theme.Card, Location = new Point(16, 136), Size = new Size(728, 156) };
        foreach (var (label, top) in new[] { (_restore, 10), (_history, 46), (_recovery, 82), (_snapshots, 118) })
        {
            label.AutoSize = false;
            label.Location = new Point(12, top);
            label.Size = new Size(704, 30);
            label.ForeColor = Theme.Text;
            card.Controls.Add(label);
        }

        _status.Location = new Point(16, 300);
        _status.Size = new Size(728, 48);
        _status.ForeColor = Theme.Muted;
        var buttons = new FlowLayoutPanel
        {
            Location = new Point(16, 356),
            Size = new Size(728, 130),
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            BackColor = Theme.Background,
        };
        var create = Theme.Primary("Create restore point now");
        var recovery = Theme.Secondary("Turn recovery back on");
        var fileHistory = Theme.Secondary("Open backup settings");
        var refresh = Theme.Secondary("Refresh");
        var ask = Theme.Secondary("Ask AI about my backups");
        create.Click += (_, _) => CreateRestorePoint(create);
        recovery.Click += (_, _) => RecoveryActions.TurnBackOn(this, _monitor, _status);
        fileHistory.Click += (_, _) => OpenSettings();
        refresh.Click += (_, _) => LoadState();
        ask.Click += (_, _) => AiAskBar.ShowDialog(this, "Backups", _restore.Text + "\r\n" + _history.Text + "\r\n" + _recovery.Text + "\r\n" + _snapshots.Text);
        buttons.Controls.AddRange(new Control[] { create, recovery, fileHistory, refresh, ask });
        Controls.Add(title);
        Controls.Add(intro);
        Controls.Add(card);
        Controls.Add(_status);
        Controls.Add(buttons);
        Shown += (_, _) => LoadState();
    }

    private void LoadState()
    {
        _restore.Text = "Reading…";
        _history.Text = "";
        _recovery.Text = "";
        _snapshots.Text = "";
        _ = Task.Run(() =>
        {
            var last = SystemQueries.ReadLastRestorePoint();
            var history = SystemQueries.ReadFileHistoryOn();
            var recovery = SystemQueries.ReadRecoveryState();
            var ours = InstallSnapshotStore.Load();
            if (IsDisposed)
                return;
            BeginInvoke(() =>
            {
                _restore.Text = last is null
                    ? "No restore point was found. System Restore may be off for drive C:."
                    : "Newest restore point: " + last.Value.ToString("yyyy-MM-dd HH:mm") + " (" + BackupReminder.Age(last.Value, DateTimeOffset.Now) + " ago).";
                _history.Text = history switch
                {
                    true => "File History is set up.",
                    false => "File History is not set up. Open backup settings to choose a drive.",
                    _ => "File History status could not be read.",
                };
                _recovery.Text = RecoveryGuard.Describe(recovery);
                _snapshots.Text = SnapshotMessages.Summary(ours.Count, ours.Count == 0 ? null : ours.Max(item => item.CreatedAt))
                    + (SetupIniStore.Load().SnapshotsEnabled ? "" : " (turned off in settings.ini)");
            });
        });
    }

    private void CreateRestorePoint(Button button)
    {
        if (!Elevation.IsAdministrator())
        {
            ElevatedUi.Open(this, "--elevated-ui", "restore-point");
            return;
        }

        button.Enabled = false;
        _status.Text = "Asking Windows for a restore point. This can take a minute…";
        _ = Task.Run(() =>
        {
            var result = WindowsCommand.PowerShell(BackupReminder.CreateRestorePointScript);
            var text = result.Code == 0
                ? "Windows accepted the request. If a restore point was already made in the last 24 hours, Windows skips the new one; the date above shows what exists."
                : "Windows did not create a restore point. " + result.StdErr.Trim();
            GuardJournal.Write(GuardKind.Backups, "You asked for a restore point. " + text);
            if (IsDisposed)
                return;
            BeginInvoke(() =>
            {
                _status.Text = text;
                button.Enabled = true;
                LoadState();
            });
        });
    }

    private static void OpenSettings()
    {
        try
        {
            Process.Start(new ProcessStartInfo("ms-settings:backup") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }
    }
}
