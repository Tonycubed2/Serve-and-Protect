using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class MainForm : Form
{
    private readonly UserConfig _config;
    private IGuardControl? _guard;
    public Action? OpenUpdates { get; set; }
    private readonly Label _defender = new();
    private readonly Label _pause = new();
    private readonly Label _hosts = new();
    private readonly Label _dns = new();
    private readonly Label _restore = new();
    private readonly Label _ransomware = new();
    private readonly Label _mail = new();
    private readonly ListBox _events = new();

    public MainForm(UserConfig config)
    {
        _config = config;
        Theme.Style(this);
        Text = ProductText.Name;
        ClientSize = new Size(980, 800);
        var logo = Branding.LogoView(160);
        logo.Location = new Point(20, 12);
        var limit = Theme.Body(ProductText.AddsToDefender + " " + ProductText.NotPerfect);
        limit.Location = new Point(250, 24);
        limit.Size = new Size(700, 72);
        var card = new Panel { BackColor = Theme.Card, Location = new Point(20, logo.Bottom + 12), Size = new Size(940, 236) };
        AddStatus(_defender, 8);
        AddStatus(_pause, 40);
        AddStatus(_hosts, 72);
        AddStatus(_dns, 104);
        AddStatus(_restore, 136);
        AddStatus(_ransomware, 168);
        AddStatus(_mail, 200);
        card.Controls.AddRange(new Control[] { _defender, _pause, _hosts, _dns, _restore, _ransomware, _mail });
        _events.Location = new Point(20, card.Bottom + 12);
        _events.Size = new Size(940, 200);
        _events.BackColor = Theme.Card;
        _events.ForeColor = Theme.Text;
        _events.BorderStyle = BorderStyle.None;
        var programs = Theme.Secondary("Checked programs");
        var journals = Theme.Secondary("Install journals");
        var test = Theme.Secondary("Send test alert");
        var mail = Theme.Secondary("Alert mail");
        var extension = Theme.Secondary("Extension folder");
        var hosts = Theme.Secondary("Restore default hosts");
        var grok = Theme.Secondary("Ask AI about the selected event");
        var uninstall = Theme.Secondary("Uninstall");
        var updates = Theme.Secondary("Updates");
        var buttons = new FlowLayoutPanel
        {
            Location = new Point(20, _events.Bottom + 8),
            Size = new Size(940, 130),
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            BackColor = Theme.Background,
        };
        buttons.Controls.AddRange(new Control[] { programs, journals, test, mail, extension, hosts, grok, updates, uninstall });
        programs.Click += (_, _) => EditPrograms();
        journals.Click += (_, _) =>
        {
            if (!Elevation.IsAdministrator())
            {
                ElevatedUi.Open(this, "--elevated-ui", "undo");
                return;
            }
            new JournalForm().Show(this);
        };
        test.Click += async (_, _) => await SendTestAsync();
        mail.Click += (_, _) => new MailSettingsForm(_config).ShowDialog(this);
        grok.Click += (_, _) =>
        {
            if (_events.SelectedItem is not string line)
            {
                MessageBox.Show("Select an event in the list first.", ProductText.Name);
                return;
            }

            AiAskBar.ShowDialog(this, "Event log", line);
        };
        var accounts = Theme.Secondary("AI accounts");
        accounts.Click += (_, _) => new AiAccountsForm().ShowDialog(this);
        buttons.Controls.Add(accounts);
        var guards = Theme.Secondary("Security guards ▾");
        guards.Click += (_, _) =>
        {
            if (_guard is not null)
                GuardMenu.BuildStrip(this, _guard).Show(guards, new Point(0, guards.Height));
        };
        var quarantine = Theme.Secondary("Quarantine");
        quarantine.Click += (_, _) =>
        {
            if (_guard is not null)
                QuarantineForm.ShowFor(this, _guard);
        };
        var backups = Theme.Secondary("Backups");
        backups.Click += (_, _) =>
        {
            if (_guard is not null)
                new BackupsForm(_guard.Guards).ShowDialog(this);
        };
        var defender = Theme.Secondary("Defender protection");
        defender.Click += (_, _) =>
        {
            if (_guard is null)
                return;
            if (!Elevation.IsAdministrator())
            {
                ElevatedUi.Open(this, "--elevated-ui", "defender");
                return;
            }
            new DefenderProtectionForm(_guard).ShowDialog(this);
        };
        buttons.Controls.AddRange(new Control[] { quarantine, guards, backups, defender });
        extension.Click += (_, _) =>
        {
            if (Directory.Exists(AppPaths.ExtensionDirectory))
                Process.Start(new ProcessStartInfo("explorer.exe", AppPaths.ExtensionDirectory) { UseShellExecute = true });
        };
        hosts.Click += (_, _) => RestoreDefaultHosts();
        updates.Click += (_, _) => OpenUpdates?.Invoke();
        uninstall.Click += (_, _) =>
        {
            if (MessageBox.Show("Remove startup tasks and turn Defender real-time protection on?", ProductText.Name, MessageBoxButtons.YesNo) == DialogResult.Yes)
            {
                Program.RunUninstall(purge: false);
                Close();
            }
        };
        Controls.Add(logo);
        Controls.Add(limit);
        Controls.Add(card);
        Controls.Add(_events);
        Controls.Add(buttons);
        var timer = new System.Windows.Forms.Timer { Interval = 500 };
        timer.Tick += (_, _) => RefreshStatus();
        timer.Start();
    }

    public void Attach(IGuardControl guard) => _guard = guard;

    private void AddStatus(Label label, int top)
    {
        label.AutoSize = false;
        label.Location = new Point(12, top);
        label.Size = new Size(910, 28);
        label.ForeColor = Theme.Text;
    }

    private void RefreshStatus()
    {
        var status = _guard?.Status;
        if (status is not null)
        {
            _defender.Text = status.Defender;
            _pause.Text = status.Pause;
            _hosts.Text = status.Hosts;
            _dns.Text = status.Dns;
            _restore.Text = status.Restore;
            _ransomware.Text = status.Ransomware;
            _mail.Text = status.Mail;
        }

        while (Log.Lines.TryDequeue(out var line))
            _events.Items.Insert(0, line);

        while (_events.Items.Count > 200)
            _events.Items.RemoveAt(_events.Items.Count - 1);
    }

    private void EditPrograms()
    {
        var selected = ProgramPickerForm.Pick(this, _config.CheckedExecutables);
        if (selected is null)
            return;
        _guard?.UpdateCheckedPrograms(selected);
        _config.CheckedExecutables = selected.ToList();
    }

    private async Task SendTestAsync()
    {
        try
        {
            await AlertSender.SendAsync(_config, ProductText.Name + " test", "This is a test alert from Serve and Protect. No password is included.");
            MessageBox.Show("Test alert sent to " + _config.AlertEmail, ProductText.Name);
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, ProductText.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private static void RestoreDefaultHosts()
    {
        const string DefaultHosts = """
            # Copyright (c) 1993-2009 Microsoft Corp.
            #
            127.0.0.1       localhost
            ::1             localhost

            """;
        if (MessageBox.Show("Replace the hosts file with the usual localhost entries and save that as the baseline?", ProductText.Name, MessageBoxButtons.YesNo) != DialogResult.Yes)
            return;
        File.WriteAllText(AppPaths.HostsFile, DefaultHosts.Replace("\n", "\r\n", StringComparison.Ordinal));
        File.Copy(AppPaths.HostsFile, AppPaths.HostsBaseline, true);
        Log.Info("The user restored the default hosts file.");
    }
}
