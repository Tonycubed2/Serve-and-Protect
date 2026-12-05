using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// One window per guard, styled like Scheduled tasks: what Windows reports now, what was quarantined,
/// and what was caught, each with the AI research link.
/// </summary>
internal sealed class GuardListForm : Form
{
    private readonly GuardKind _kind;
    private readonly IGuardMonitor _monitor;
    private readonly ListView _list = new();
    private readonly Label _status = new();
    private readonly Button _restore;

    public GuardListForm(GuardKind kind, IGuardMonitor monitor, IGuardControl? control = null)
    {
        _kind = kind;
        _monitor = monitor;
        Theme.Style(this);
        Text = GuardText.Title(kind);
        ClientSize = new Size(1000, 600);
        var intro = Theme.Body(GuardText.WhatHappens(kind) + " Serve and Protect sees a change a few seconds after Windows makes it. Items that were here before the first run are only reported.");
        intro.Location = new Point(16, 12);
        intro.Size = new Size(960, 44);
        intro.MaximumSize = new Size(960, 0);
        _list.View = View.Details;
        _list.FullRowSelect = true;
        _list.Location = new Point(16, 60);
        _list.Size = new Size(968, 440);
        _list.BackColor = Theme.Card;
        _list.ForeColor = Theme.Text;
        _list.Columns.Add("Name", 260);
        _list.Columns.Add("Where", 140);
        _list.Columns.Add("Status", 170);
        _list.Columns.Add("Detail", 380);
        _status.Location = new Point(16, 506);
        _status.Size = new Size(968, 24);
        _status.ForeColor = Theme.Muted;
        var buttons = new FlowLayoutPanel
        {
            Location = new Point(16, 536),
            Size = new Size(968, 56),
            FlowDirection = FlowDirection.LeftToRight,
            BackColor = Theme.Background,
        };
        var refresh = Theme.Secondary("Refresh");
        var ask = Theme.Secondary("Ask AI about the selected item");
        _restore = Theme.Secondary("Restore selected from quarantine");
        refresh.Click += (_, _) => LoadItems();
        ask.Click += (_, _) => AskSelected();
        _restore.Click += (_, _) => RestoreSelected();
        buttons.Controls.Add(refresh);
        buttons.Controls.Add(ask);
        buttons.Controls.Add(_restore);
        var aiDecisions = Theme.Secondary("AI decisions (override)…");
        aiDecisions.Click += (_, _) =>
        {
            using var form = new AiDecisionsForm(control, kind);
            form.ShowDialog(this);
            LoadItems();
        };
        buttons.Controls.Add(aiDecisions);
        if (kind == GuardKind.Recovery)
        {
            var repair = Theme.Secondary("Turn recovery back on");
            repair.Click += (_, _) => RecoveryActions.TurnBackOn(this, _monitor, _status);
            buttons.Controls.Add(repair);
        }

        Controls.Add(intro);
        Controls.Add(_list);
        Controls.Add(_status);
        Controls.Add(buttons);
        Shown += (_, _) => LoadItems();
    }

    private void LoadItems()
    {
        _status.Text = "Reading from Windows…";
        _list.Items.Clear();
        _ = Task.Run(() =>
        {
            IReadOnlyList<GuardItem>? items = null;
            string? error = null;
            try
            {
                items = _monitor.Read(_kind);
                if (_kind == GuardKind.DefenderExclusions)
                {
                    var settings = _monitor.Read(GuardKind.DefenderSettings);
                    if (settings is not null)
                        items = (items ?? Array.Empty<GuardItem>()).Concat(settings).ToList();
                }
            }
            catch (Exception ex)
            {
                error = ex.Message;
            }

            var statuses = items?.Select(item => _monitor.StatusOf(item)).ToList();
            var quarantined = QuarantineStore.For(_kind);
            var events = _monitor.Events(_kind);
            if (IsDisposed)
                return;
            BeginInvoke(() => Fill(items, statuses, quarantined, events, error));
        });
    }

    private void Fill(IReadOnlyList<GuardItem>? items, List<string>? statuses, IReadOnlyList<QuarantineRecord> quarantined, IReadOnlyList<GuardEventRecord> events, string? error)
    {
        _list.BeginUpdate();
        _list.Items.Clear();
        foreach (var record in quarantined)
        {
            var row = new ListViewItem(record.Name) { ForeColor = Theme.Warn, Tag = record };
            row.SubItems.Add("Quarantine");
            row.SubItems.Add("Quarantined " + record.At.ToString("yyyy-MM-dd HH:mm"));
            row.SubItems.Add(record.Data ?? record.Key);
            _list.Items.Add(row);
        }

        if (items is not null && statuses is not null)
        {
            var rows = items.Select((item, index) => (item, status: statuses[index]))
                .OrderBy(pair => pair.status == "Before first run" ? 1 : 0)
                .ThenBy(pair => pair.item.Name, StringComparer.OrdinalIgnoreCase);
            foreach (var (item, status) in rows)
            {
                var row = new ListViewItem(item.Name) { Tag = item };
                row.SubItems.Add(item.Note ?? "");
                row.SubItems.Add(status);
                row.SubItems.Add(item.Detail);
                if (status is "New" or "Waiting for your answer")
                    row.ForeColor = Theme.Warn;
                _list.Items.Add(row);
            }
        }

        foreach (var record in events.Take(100))
        {
            var row = new ListViewItem(record.Title) { ForeColor = Theme.Muted, Tag = record };
            row.SubItems.Add("Caught");
            row.SubItems.Add(record.Time.ToString("yyyy-MM-dd HH:mm"));
            row.SubItems.Add(record.Detail.Replace("\r\n", " ", StringComparison.Ordinal));
            _list.Items.Add(row);
        }

        _list.EndUpdate();
        _restore.Visible = quarantined.Count > 0;
        _status.Text = error is not null
            ? "Windows could not be read: " + error
            : (items?.Count ?? 0) + " items, " + quarantined.Count + " in quarantine, " + events.Count + " caught.";
    }

    private void AskSelected()
    {
        if (_list.SelectedItems.Count == 0)
        {
            _status.Text = "Select an item first.";
            return;
        }

        var details = _list.SelectedItems[0].Tag switch
        {
            GuardItem item => GuardText.Title(_kind) + ": " + item.Name + "\r\nWhere: " + (item.Note ?? "") + "\r\nDetail: " + item.Detail,
            QuarantineRecord record => "Quarantined " + GuardText.Title(_kind) + ": " + record.Name + "\r\n" + (record.Data ?? record.Key),
            GuardEventRecord record => record.Title + "\r\n" + record.Detail,
            _ => _list.SelectedItems[0].Text,
        };
        AiAskBar.ShowDialog(this, GuardText.Title(_kind), details);
    }

    private void RestoreSelected()
    {
        if (_list.SelectedItems.Count == 0 || _list.SelectedItems[0].Tag is not QuarantineRecord record)
        {
            _status.Text = "Select a quarantined item first.";
            return;
        }

        if (MessageBox.Show(this, "Put " + record.Name + " back the way it was, and trust it from now on?", ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
            return;
        try
        {
            _monitor.RestoreFromWindow(record);
            _status.Text = record.Name + " was restored.";
        }
        catch (Exception ex)
        {
            _status.Text = "Could not restore it: " + ex.Message;
        }

        LoadItems();
    }
}

internal static class RecoveryActions
{
    public static void TurnBackOn(IWin32Window owner, IGuardMonitor monitor, Label status)
    {
        if (MessageBox.Show(owner, "Turn on automatic recovery at boot, show boot failures, and turn on the Windows Recovery Environment?", ProductText.Name, MessageBoxButtons.YesNo) != DialogResult.Yes)
            return;
        status.Text = "Turning recovery back on…";
        _ = Task.Run(() =>
        {
            monitor.RunOwnChange(GuardKind.Recovery, () =>
            {
                SystemQueries.Repair(RecoveryTamper.BootRecoveryDisabled);
                SystemQueries.Repair(RecoveryTamper.BootFailuresIgnored);
                SystemQueries.Repair(RecoveryTamper.WinReDisabled);
            });
            var state = SystemQueries.ReadRecoveryState();
            GuardJournal.Write(GuardKind.Recovery, "You turned recovery back on. " + RecoveryGuard.Describe(state));
            status.BeginInvoke(() => status.Text = RecoveryGuard.Describe(state));
        });
    }
}
