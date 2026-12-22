using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>Updates window: versions, last updated time, schedule, and install controls.</summary>
internal sealed class UpdateForm : Form
{
    private readonly Label _current;
    private readonly Label _latest;
    private readonly Label _updated;
    private readonly Label _checked;
    private readonly Label _next;
    private readonly Label _result;
    private readonly TextBox _notes;
    private readonly Button _install;
    private readonly Button _check;
    private readonly CheckBox _auto;
    private readonly ComboBox _mode;
    private readonly ComboBox _interval;
    private readonly NumericUpDown _customMinutes;
    private readonly DateTimePicker _dailyTime;
    private readonly DateTimePicker _weeklyTime;
    private readonly CheckBox[] _weekDays;
    private readonly Label _intervalLabel;
    private readonly Label _dailyLabel;
    private readonly Label _weeklyLabel;
    private readonly Label _modeLabel;
    private readonly FlowLayoutPanel _buttonRow;
    private readonly ServiceClient? _client;
    private readonly System.Windows.Forms.Timer _refresh;
    private UpdateOffer? _offer;
    private UpdateStatus _last = new();
    private bool _loading;

    private UpdateForm(ServiceClient? client)
    {
        _client = client;
        Theme.Style(this);
        Text = ProductText.Name + " — Updates";
        ClientSize = new Size(760, 760);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;

        _current = StatusLabel("Current version: " + Core.ProductVersion.Display);
        _latest = StatusLabel("Latest available: checking…");
        _updated = StatusLabel("Last updated: never");
        _checked = StatusLabel("Last check: never");
        _next = StatusLabel("Next scheduled check: …");
        _result = StatusLabel("Last result: no update has run yet");

        _auto = new CheckBox
        {
            Text = "Install updates automatically in the background",
            AutoSize = true,
            ForeColor = Theme.Text,
            Checked = SetupIniStore.Load().AutoUpdate,
        };
        _auto.CheckedChanged += (_, _) => SaveSchedule();

        _modeLabel = FieldLabel("Schedule");
        _mode = new ComboBox
        {
            DropDownStyle = ComboBoxStyle.DropDownList,
            Size = new Size(280, 28),
        };
        _mode.Items.AddRange(new object[] { "Every N minutes/hours", "Daily at a chosen time", "Weekly on chosen days" });
        _mode.SelectedIndex = 0;
        _mode.SelectedIndexChanged += (_, _) =>
        {
            ShowScheduleFields();
            SaveSchedule();
        };

        _intervalLabel = FieldLabel("Interval");
        _interval = new ComboBox
        {
            DropDownStyle = ComboBoxStyle.DropDownList,
            Size = new Size(200, 28),
        };
        _interval.Items.AddRange(new object[] { "15 minutes", "30 minutes", "60 minutes", "2 hours", "6 hours", "12 hours", "Custom" });
        _interval.SelectedIndex = 2;
        _customMinutes = new NumericUpDown
        {
            Size = new Size(80, 28),
            Minimum = UpdateSchedule.MinIntervalMinutes,
            Maximum = UpdateSchedule.MaxIntervalMinutes,
            Value = UpdateSchedule.DefaultIntervalMinutes,
        };
        _interval.SelectedIndexChanged += (_, _) =>
        {
            _customMinutes.Enabled = _interval.SelectedIndex == 6;
            SaveSchedule();
        };
        _customMinutes.ValueChanged += (_, _) => SaveSchedule();

        _dailyLabel = FieldLabel("Daily at");
        _dailyTime = TimePicker();

        _weeklyLabel = FieldLabel("Weekly at");
        _weeklyTime = TimePicker();
        _weekDays = new CheckBox[7];
        var names = new[] { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
        for (var i = 0; i < 7; i++)
        {
            _weekDays[i] = new CheckBox
            {
                Text = names[i],
                AutoSize = true,
                ForeColor = Theme.Text,
                Checked = i == 0,
            };
            _weekDays[i].CheckedChanged += (_, _) => SaveSchedule();
        }

        _dailyTime.ValueChanged += (_, _) => SaveSchedule();
        _weeklyTime.ValueChanged += (_, _) => SaveSchedule();

        _notes = Theme.ReadOnlyDetails("", Point.Empty, new Size(728, 340));
        _install = Theme.Primary("Install now");
        _install.Enabled = false;
        _install.Click += async (_, _) => await InstallAsync();
        _check = Theme.Secondary("Check for updates");
        _check.Click += async (_, _) => await CheckAsync();
        var close = Theme.Secondary("Close");
        close.Click += (_, _) => Close();
        _buttonRow = Theme.ButtonRow(_install, _check, close);

        Controls.Add(_current);
        Controls.Add(_latest);
        Controls.Add(_updated);
        Controls.Add(_checked);
        Controls.Add(_next);
        Controls.Add(_result);
        Controls.Add(_auto);
        Controls.Add(_modeLabel);
        Controls.Add(_mode);
        Controls.Add(_intervalLabel);
        Controls.Add(_interval);
        Controls.Add(_customMinutes);
        Controls.Add(_dailyLabel);
        Controls.Add(_dailyTime);
        Controls.Add(_weeklyLabel);
        Controls.Add(_weeklyTime);
        foreach (var day in _weekDays)
            Controls.Add(day);
        Controls.Add(_notes);
        Controls.Add(_buttonRow);

        _refresh = new System.Windows.Forms.Timer { Interval = 4000 };
        _refresh.Tick += (_, _) => RefreshStatusOnly();
        LoadSchedule(UpdateSchedule.FromSetup(SetupIniStore.Load()));
        ShowScheduleFields();
        Arrange();
        Shown += async (_, _) =>
        {
            _refresh.Start();
            RefreshStatusOnly();
            await CheckAsync();
        };
        FormClosed += (_, _) => _refresh.Stop();
    }

    public static void CheckAndShow(IWin32Window owner, ServiceClient? client = null)
    {
        using var form = new UpdateForm(client);
        form.ShowDialog(owner);
    }

    private static Label StatusLabel(string text) => new()
    {
        ForeColor = Theme.Text,
        Text = text,
        AutoSize = false,
    };

    private static Label FieldLabel(string text) => new()
    {
        Text = text,
        AutoSize = true,
        ForeColor = Theme.Muted,
    };

    private static DateTimePicker TimePicker() => new()
    {
        Format = DateTimePickerFormat.Custom,
        CustomFormat = "HH:mm",
        ShowUpDown = true,
        Size = new Size(90, 28),
        Value = DateTime.Today.AddHours(3),
    };

    private float UiScale => Math.Max(0.5f, Font.Size / 10f);

    private int S(int value) => Math.Max(1, (int)Math.Round(value * UiScale));

    private void ShowScheduleFields()
    {
        var interval = _mode.SelectedIndex <= 0;
        var daily = _mode.SelectedIndex == 1;
        var weekly = _mode.SelectedIndex == 2;
        _intervalLabel.Visible = interval;
        _interval.Visible = interval;
        _customMinutes.Visible = interval;
        _dailyLabel.Visible = daily;
        _dailyTime.Visible = daily;
        _weeklyLabel.Visible = weekly;
        _weeklyTime.Visible = weekly;
        foreach (var day in _weekDays)
            day.Visible = weekly;
        _customMinutes.Enabled = interval && _interval.SelectedIndex == 6;
        Arrange();
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        Arrange();
    }

    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        Arrange();
    }

    protected override void OnLayout(LayoutEventArgs levent)
    {
        base.OnLayout(levent);
        Arrange();
    }

    private bool _arranging;

    private void Arrange()
    {
        if (_arranging || _buttonRow is null || ClientSize.Width <= 0)
            return;
        _arranging = true;
        try
        {
            var pad = S(16);
            var width = Math.Max(S(200), ClientSize.Width - pad * 2);
            var y = pad;
            foreach (var label in new[] { _current, _latest, _updated, _checked, _next, _result })
            {
                label.Location = new Point(pad, y);
                Theme.FitWrapped(label, width);
                y = label.Bottom + S(4);
            }

            y += S(8);
            _auto.Location = new Point(pad, y);
            y = _auto.Bottom + S(12);

            _modeLabel.Location = new Point(pad, y + S(4));
            _mode.Location = new Point(pad + S(104), y);
            y = Math.Max(_modeLabel.Bottom, _mode.Bottom) + S(10);

            if (_mode.SelectedIndex <= 0)
            {
                _intervalLabel.Location = new Point(pad, y + S(4));
                _interval.Location = new Point(pad + S(104), y);
                _customMinutes.Location = new Point(_interval.Right + S(12), y);
                y = Math.Max(_intervalLabel.Bottom, _interval.Bottom) + S(12);
            }
            else if (_mode.SelectedIndex == 1)
            {
                _dailyLabel.Location = new Point(pad, y + S(4));
                _dailyTime.Location = new Point(pad + S(104), y);
                y = Math.Max(_dailyLabel.Bottom, _dailyTime.Bottom) + S(12);
            }
            else
            {
                var dayLeft = pad + S(104);
                for (var i = 0; i < _weekDays.Length; i++)
                    _weekDays[i].Location = new Point(dayLeft + i * S(70), y);
                y = _weekDays.Max(day => day.Bottom) + S(8);
                _weeklyLabel.Location = new Point(pad, y + S(4));
                _weeklyTime.Location = new Point(pad + S(104), y);
                y = Math.Max(_weeklyLabel.Bottom, _weeklyTime.Bottom) + S(12);
            }

            var buttonsHeight = Math.Max(_buttonRow.Height, S(52));
            _notes.Location = new Point(pad, y);
            _notes.Size = new Size(width, Math.Max(S(80), ClientSize.Height - buttonsHeight - y - S(8)));
        }
        finally
        {
            _arranging = false;
        }
    }

    private void LoadSchedule(UpdateSchedule schedule)
    {
        _loading = true;
        _auto.Checked = schedule.AutoUpdate;
        _mode.SelectedIndex = schedule.Mode switch
        {
            UpdateScheduleMode.Daily => 1,
            UpdateScheduleMode.Weekly => 2,
            _ => 0,
        };
        var minutes = UpdateSchedule.ClampInterval(schedule.IntervalMinutes);
        var preset = Array.IndexOf(UpdateSchedule.IntervalPresets, minutes);
        _interval.SelectedIndex = preset >= 0 ? preset : 6;
        _customMinutes.Value = minutes;
        _dailyTime.Value = DateTime.Today.Add(schedule.DailyTime);
        _weeklyTime.Value = DateTime.Today.Add(schedule.WeeklyTime);
        for (var i = 0; i < 7; i++)
            _weekDays[i].Checked = schedule.WeeklyDays.Contains((DayOfWeek)i);
        _loading = false;
        ShowScheduleFields();
    }

    private UpdateSchedule ReadSchedule()
    {
        var minutes = _interval.SelectedIndex == 6
            ? (int)_customMinutes.Value
            : UpdateSchedule.IntervalPresets[Math.Clamp(_interval.SelectedIndex, 0, UpdateSchedule.IntervalPresets.Length - 1)];
        var days = new List<DayOfWeek>();
        for (var i = 0; i < 7; i++)
        {
            if (_weekDays[i].Checked)
                days.Add((DayOfWeek)i);
        }

        return new UpdateSchedule
        {
            AutoUpdate = _auto.Checked,
            Mode = _mode.SelectedIndex switch
            {
                1 => UpdateScheduleMode.Daily,
                2 => UpdateScheduleMode.Weekly,
                _ => UpdateScheduleMode.Interval,
            },
            IntervalMinutes = minutes,
            DailyTime = _dailyTime.Value.TimeOfDay,
            WeeklyTime = _weeklyTime.Value.TimeOfDay,
            WeeklyDays = days,
        };
    }

    private void SaveSchedule()
    {
        if (_loading)
            return;
        try
        {
            var schedule = ReadSchedule();
            if (_client?.Connected == true)
                _last = _client.SetUpdateSchedule(schedule);
            else
            {
                var ini = SetupIniStore.Load();
                schedule.ApplyTo(ini);
                SetupIniStore.Save(ini);
                _last = BackgroundUpdater.SetSchedule(schedule);
            }

            ShowStatus(_last);
        }
        catch (Exception ex)
        {
            _result.Text = "Could not save the update schedule: " + ex.Message;
            Arrange();
        }
    }

    private void RefreshStatusOnly()
    {
        try
        {
            _last = _client?.Connected == true ? _client.ReadUpdateStatus() : BackgroundUpdater.CurrentStatus();
            ShowStatus(_last);
        }
        catch
        {
            // The window still shows the last known status.
        }
    }

    private async Task CheckAsync()
    {
        _check.Enabled = false;
        try
        {
            if (_client?.Connected == true)
            {
                _last = await Task.Run(() => _client.CheckForUpdates(force: true, installIfNewer: false, manual: true)).ConfigureAwait(true);
                ShowStatus(_last);
                EnableInstall(_last.UpdateAvailable);
                return;
            }

            _offer = await UpdateChecker.CheckAsync(CancellationToken.None);
            var local = BackgroundUpdater.CurrentStatus();
            if (_offer is null)
            {
                local.LatestVersion = Core.ProductVersion.Display;
                local.UpdateAvailable = false;
                local.LastResult = "This is the newest version.";
                ShowStatus(local);
                EnableInstall(false);
                return;
            }

            local.LatestVersion = _offer.Version.ToString();
            local.UpdateAvailable = true;
            local.ReleaseNotes = _offer.Release.Notes;
            local.ReleaseName = _offer.Release.Name;
            local.LastResult = "Version " + _offer.Version + " is available.";
            ShowStatus(local);
            EnableInstall(true);
        }
        catch (Exception ex)
        {
            _result.Text = "Could not check for updates: " + ex.Message;
            Arrange();
        }
        finally
        {
            _check.Enabled = true;
        }
    }

    private void ShowStatus(UpdateStatus status)
    {
        _last = status;
        _current.Text = "Current version: " + (string.IsNullOrWhiteSpace(status.CurrentVersion) ? Core.ProductVersion.Display : status.CurrentVersion);
        _latest.Text = "Latest available: " + (string.IsNullOrWhiteSpace(status.LatestVersion) ? "unknown" : status.LatestVersion);
        _updated.Text = "Last updated: " + UpdateHistory.FormatTimestamp(status.LastUpdated)
            + (string.IsNullOrWhiteSpace(status.LastUpdatedVersion) ? "" : " (" + status.LastUpdatedVersion + ")");
        _checked.Text = "Last check: " + UpdateHistory.FormatTimestamp(status.LastCheck);
        _next.Text = status.AutoUpdate
            ? "Next scheduled check: " + UpdateHistory.FormatTimestamp(status.NextCheck) + " · " + (status.ScheduleSummary ?? "")
            : "Next scheduled check: automatic updates are off";
        var result = string.IsNullOrWhiteSpace(status.LastResult) ? "no update has run yet" : status.LastResult;
        if (status.Deferred)
            result = GameDetection.DeferredMessage(status.DeferredVersion);
        if (!string.IsNullOrWhiteSpace(status.LastError))
            result += " Last error: " + status.LastError;
        if (status.GameActive && !string.IsNullOrWhiteSpace(status.GameReason))
            result += " " + status.GameReason;
        _result.Text = "Last result: " + result;
        Arrange();
        _loading = true;
        _auto.Checked = status.AutoUpdate;
        _loading = false;
        if (!string.IsNullOrWhiteSpace(status.ReleaseNotes) || !string.IsNullOrWhiteSpace(status.ReleaseName))
            _notes.Text = ((status.ReleaseName ?? "") + "\r\n\r\n" + (status.ReleaseNotes ?? "")).Replace("\r\n", "\n").Replace("\n", "\r\n");
        else
            _notes.Text = status.Summary();
        EnableInstall(status.UpdateAvailable || status.Deferred);
        Arrange();
    }

    private void EnableInstall(bool available)
    {
        _install.Enabled = available;
        _install.Text = "Install now";
    }

    private async Task InstallAsync()
    {
        if (_last.GameActive)
        {
            var answer = MessageBox.Show(this,
                "A game appears to be running.\r\n\r\n" + (_last.GameReason ?? "") + "\r\n\r\nInstalling now restarts Serve and Protect and may hitch or steal focus. Install anyway?",
                ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (answer != DialogResult.Yes)
                return;
        }

        _install.Enabled = false;
        try
        {
            if (_client?.Connected == true)
            {
                _result.Text = "The service is downloading, verifying and installing the update…";
                _last = await Task.Run(() => _client.CheckForUpdates(force: true, installIfNewer: true, manual: true)).ConfigureAwait(true);
                ShowStatus(_last);
                if (!string.IsNullOrWhiteSpace(_last.LastError))
                    _install.Enabled = true;
                return;
            }

            if (_offer is null)
                return;
            var progress = new Progress<string>(text => _result.Text = text);
            var path = await UpdateChecker.DownloadVerifiedAsync(_offer, progress, CancellationToken.None);
            _result.Text = "SHA-256 verified. Starting the installer…";
            UpdateChecker.RunInstaller(path);
            Close();
        }
        catch (Exception ex)
        {
            _result.Text = ex.Message;
            _install.Enabled = true;
        }
    }
}
