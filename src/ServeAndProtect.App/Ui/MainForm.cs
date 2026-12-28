using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class MainForm : Form
{
    private readonly UserConfig _config;
    private IGuardControl? _guard;
    public Action? OpenUpdates { get; set; }
    public Action? AttentionRequested { get; set; }
    private readonly PictureBox _logo;
    private readonly Label _banner;
    private readonly Label _version;
    private readonly Label _releaseDate;
    private Font? _versionFont;
    private Font? _releaseFont;
    private readonly Panel _header = new();
    private readonly Panel _attention = new() { Visible = false, Dock = DockStyle.Top, Height = 84 };
    private readonly Label _attentionText = new();
    private readonly Panel _statusHost = new();
    private readonly Panel _card = new();
    private readonly Panel _eventHost = new();
    private readonly Label _defender = new();
    private readonly Label _pause = new();
    private readonly Label _hosts = new();
    private readonly Label _dns = new();
    private readonly Label _restore = new();
    private readonly Label _ransomware = new();
    private readonly Label _mail = new();
    private readonly ListBox _events = new();
    private readonly FlowLayoutPanel _buttons = null!;
    private System.Windows.Forms.Timer? _timer;
    private bool _layingOut;
    private bool _ready;

    public MainForm(UserConfig config)
    {
        _config = config;
        Theme.Style(this);
        Text = ProductText.Name;
        MinimumSize = new Size(820, 720);
        ClientSize = new Size(980, 800);

        _logo = Branding.LogoView(160);
        _banner = Theme.Body(ProductText.AddsToDefender + " " + ProductText.NotPerfect);
        _banner.ForeColor = Theme.Muted;
        _version = VersionLabel("AppVersion", ProductRelease.VersionLabel);
        _releaseDate = VersionLabel("ReleaseDate", ProductRelease.DateLabel);
        _header.BackColor = Theme.Background;
        _header.Controls.Add(_logo);
        _header.Controls.Add(_banner);
        _header.Controls.Add(_version);
        _header.Controls.Add(_releaseDate);
        _header.Dock = DockStyle.Top;

        _card.BackColor = Theme.Card;
        foreach (var label in StatusLabels())
        {
            label.AutoSize = false;
            label.ForeColor = Theme.Text;
            _card.Controls.Add(label);
        }

        _statusHost.BackColor = Theme.Background;
        _statusHost.Dock = DockStyle.Top;
        _statusHost.Controls.Add(_card);

        _events.BackColor = Theme.Card;
        _events.ForeColor = Theme.Text;
        _events.BorderStyle = BorderStyle.None;
        _events.Dock = DockStyle.Fill;
        _events.IntegralHeight = false;
        _eventHost.BackColor = Theme.Background;
        _eventHost.Dock = DockStyle.Fill;
        _eventHost.Controls.Add(_events);

        var programs = Theme.Secondary("Checked programs");
        var journals = Theme.Secondary("Install journals");
        var test = Theme.Secondary("Send test alert");
        var mail = Theme.Secondary("Alert mail");
        var extension = Theme.Secondary("Extension folder");
        var hosts = Theme.Secondary("Restore default hosts");
        var grok = Theme.Secondary("Ask AI about the selected event");
        var uninstall = Theme.Secondary("Uninstall");
        var updates = Theme.Secondary("Updates");
        var accounts = Theme.Secondary("AI accounts");
        var guards = Theme.Secondary("Security guards ▾");
        var quarantine = Theme.Secondary("Quarantine");
        var backups = Theme.Secondary("Backups");
        var defender = Theme.Secondary("Defender protection");
        _buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            BackColor = Theme.Background,
            Padding = new Padding(16, 8, 16, 12),
        };
        foreach (var button in new[] { programs, journals, test, mail, extension, hosts, grok, updates, uninstall, accounts, quarantine, guards, backups, defender })
        {
            button.Margin = new Padding(4, 4, 8, 4);
            button.MinimumSize = new Size(110, 36);
            _buttons.Controls.Add(button);
        }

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
        accounts.Click += (_, _) => new AiAccountsForm().ShowDialog(this);
        guards.Click += (_, _) =>
        {
            if (_guard is not null)
                GuardMenu.BuildStrip(this, _guard).Show(guards, new Point(0, guards.Height));
        };
        quarantine.Click += (_, _) =>
        {
            if (_guard is not null)
                QuarantineForm.ShowFor(this, _guard);
        };
        backups.Click += (_, _) =>
        {
            if (_guard is not null)
                new BackupsForm(_guard).ShowDialog(this);
        };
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

        _attention.BackColor = Theme.Card;
        _attention.Padding = new Padding(12, 8, 12, 8);
        _attentionText.ForeColor = Theme.Warn;
        _attentionText.Dock = DockStyle.Fill;
        _attentionText.TextAlign = ContentAlignment.MiddleLeft;
        var reviewAttention = Theme.Primary("Review");
        reviewAttention.Dock = DockStyle.Right;
        reviewAttention.Click += (_, _) => AttentionRequested?.Invoke();
        _attention.Controls.Add(_attentionText);
        _attention.Controls.Add(reviewAttention);

        Controls.Add(_eventHost);
        Controls.Add(_buttons);
        Controls.Add(_statusHost);
        Controls.Add(_attention);
        Controls.Add(_header);

        _ready = true;
        ApplyStatus(new GuardStatus());
        LayoutChrome();

        _timer = new System.Windows.Forms.Timer { Interval = 500 };
        _timer.Tick += (_, _) => RefreshStatus();
        _timer.Start();
    }

    public void Attach(IGuardControl guard) => _guard = guard;

    /// <summary>The banner at the top of the window while a missed block still needs the person. Hidden when there is nothing to review.</summary>
    internal void SetAttention(int count, string? headline)
    {
        if (count <= 0)
        {
            _attention.Visible = false;
            return;
        }

        _attentionText.Text = count == 1
            ? "A blocked change still needs you. " + (string.IsNullOrWhiteSpace(headline) ? "Review it before it is forgotten." : headline)
            : count + " blocked changes still need you. Review them before they are forgotten.";
        _attention.Visible = true;
    }

    internal FlowLayoutPanel ButtonStrip => _buttons;

    internal void ApplyStatus(GuardStatus status)
    {
        _defender.Text = status.Defender;
        _pause.Text = status.Pause;
        _hosts.Text = status.Hosts;
        _dns.Text = status.Dns;
        _restore.Text = status.Restore;
        _ransomware.Text = status.Ransomware;
        _mail.Text = status.Mail;
        LayoutChrome();
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        LayoutChrome();
    }

    protected override void OnDpiChanged(DpiChangedEventArgs e)
    {
        base.OnDpiChanged(e);
        LayoutChrome();
    }

    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        LayoutChrome();
    }

    protected override void OnLayout(LayoutEventArgs levent)
    {
        base.OnLayout(levent);
        LayoutChrome();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _timer?.Dispose();
            _versionFont?.Dispose();
            _releaseFont?.Dispose();
        }
        base.Dispose(disposing);
    }

    private Label[] StatusLabels() => [_defender, _pause, _hosts, _dns, _restore, _ransomware, _mail];

    private static Label VersionLabel(string name, string text) => new()
    {
        Name = name,
        Text = text,
        AutoSize = false,
        AutoEllipsis = false,
        UseMnemonic = false,
        ForeColor = Theme.LogoGreen,
        BackColor = Theme.Background,
        TextAlign = ContentAlignment.MiddleLeft,
    };

    /// <summary>
    /// Places the version and release date in the space under the disclaimer and to the right of the logo.
    /// The version font grows to fill that rectangle; the date stays smaller underneath.
    /// </summary>
    private void LayoutVersionBlock(int left, int top, int width, int logoBottom)
    {
        var gap = S(4);
        var minHeight = S(78);
        var bottom = Math.Max(logoBottom, top + minHeight);
        var height = Math.Max(minHeight, bottom - top);
        var dateHeight = Math.Max(S(18), (int)Math.Round(height * 0.26));
        var versionHeight = Math.Max(S(32), height - dateHeight - gap);
        var boxWidth = Math.Max(S(120), width);

        var versionPoints = FitFontPoints(_version.Text, FontStyle.Bold, boxWidth, versionHeight, 12f * UiScale, 72f * UiScale);
        ApplyOwnedFont(_version, ref _versionFont, versionPoints, FontStyle.Bold);
        _version.Location = new Point(left, top);
        _version.Size = new Size(boxWidth, Math.Max(versionHeight, MeasureLine(_version).Height + S(2)));

        var dateCap = Math.Max(9f * UiScale, Math.Min(18f * UiScale, versionPoints * 0.34f));
        var datePoints = FitFontPoints(_releaseDate.Text, FontStyle.Regular, boxWidth, dateHeight, 8f * UiScale, dateCap);
        ApplyOwnedFont(_releaseDate, ref _releaseFont, datePoints, FontStyle.Regular);
        _releaseDate.Location = new Point(left, _version.Bottom + gap);
        _releaseDate.Size = new Size(boxWidth, Math.Max(dateHeight, MeasureLine(_releaseDate).Height + S(2)));
    }

    private static Size MeasureLine(Label label) =>
        TextRenderer.MeasureText(label.Text ?? "", label.Font, Size.Empty, TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);

    private static float FitFontPoints(string text, FontStyle style, int width, int height, float minPoints, float maxPoints)
    {
        var lo = Math.Max(6f, minPoints);
        var hi = Math.Max(lo, maxPoints);
        var best = lo;
        var slackW = Math.Max(1, width - 6);
        var slackH = Math.Max(1, height - 4);
        var flags = TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine;
        for (var i = 0; i < 14; i++)
        {
            var mid = (lo + hi) / 2f;
            using var font = new Font("Segoe UI", mid, style, GraphicsUnit.Point);
            var size = TextRenderer.MeasureText(text ?? "", font, Size.Empty, flags);
            if (size.Width <= slackW && size.Height <= slackH)
            {
                best = mid;
                lo = mid;
            }
            else
            {
                hi = mid;
            }
        }

        return best;
    }

    private static void ApplyOwnedFont(Label label, ref Font? owned, float points, FontStyle style)
    {
        if (owned is not null && Math.Abs(owned.Size - points) < 0.15f && owned.Style == style)
        {
            label.Font = owned;
            return;
        }

        var next = new Font("Segoe UI", points, style, GraphicsUnit.Point);
        label.Font = next;
        owned?.Dispose();
        owned = next;
    }

    private float UiScale => Math.Max(0.5f, Font.Size / 10f);

    private int S(int value) => Math.Max(1, (int)Math.Round(value * UiScale));

    private void LayoutChrome()
    {
        if (!_ready || _layingOut || _logo is null || _banner is null || _version is null || _releaseDate is null || ClientSize.Width <= 0 || ClientSize.Height <= 0)
            return;
        _layingOut = true;
        try
        {
            var pad = S(20);
            var gap = S(12);
            _logo.Location = new Point(pad, S(12));
            var bannerLeft = _logo.Right + S(16);
            var bannerWidth = Math.Max(S(200), ClientSize.Width - bannerLeft - pad);
            _banner.Location = new Point(bannerLeft, S(16));
            Theme.FitWrapped(_banner, bannerWidth);
            LayoutVersionBlock(bannerLeft, _banner.Bottom + S(8), bannerWidth, _logo.Bottom);
            _header.Height = Math.Max(_logo.Bottom, Math.Max(_banner.Bottom, _releaseDate.Bottom)) + gap;

            var cardWidth = Math.Max(S(200), ClientSize.Width - pad * 2);
            _card.Location = new Point(pad, 0);
            _card.Width = cardWidth;
            var innerPad = S(12);
            var labelWidth = Math.Max(S(120), cardWidth - innerPad * 2);
            var top = S(8);
            foreach (var label in StatusLabels())
            {
                label.Location = new Point(innerPad, top);
                Theme.FitWrapped(label, labelWidth);
                top = label.Bottom + S(4);
            }

            _card.Height = top + S(8);
            _statusHost.Height = _card.Height + gap;
            _eventHost.Padding = new Padding(pad, 0, pad, S(8));
            _buttons.Padding = new Padding(S(16), S(8), S(16), S(12));
            foreach (Control child in _buttons.Controls)
            {
                child.Margin = new Padding(S(4), S(4), S(8), S(4));
                if (child is Button button)
                    button.MinimumSize = new Size(S(110), S(36));
            }
        }
        finally
        {
            _layingOut = false;
        }
    }

    private void RefreshStatus()
    {
        ApplyStatus(_guard?.Status ?? new GuardStatus
        {
            Defender = _defender.Text,
            Pause = _pause.Text,
            Hosts = _hosts.Text,
            Dns = _dns.Text,
            Restore = _restore.Text,
            Ransomware = _ransomware.Text,
            Mail = _mail.Text,
        });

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
