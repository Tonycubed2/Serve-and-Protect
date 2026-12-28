using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Quarantine: everything Serve and Protect quarantined or blocked, plus what Windows Defender quarantined, with
/// what happened, who decided, and buttons to Allow, Allow this one time, or Ban and delete.
/// </summary>
internal sealed class QuarantineForm : Form
{
    private static QuarantineForm? _open;

    private readonly IGuardControl _guard;
    private readonly ListView _list = new();
    private readonly TextBox _details = new();
    private readonly Label _status = new();
    private readonly Button _allow = Theme.Primary("Allow");
    private readonly Button _once = Theme.Secondary("Allow this one time");
    private readonly Button _ban = Theme.Secondary("Ban and delete");
    private readonly Button _undo = Theme.Secondary(UndoOfferText.UndoButton);
    private readonly Button _keep = Theme.Secondary(UndoOfferText.KeepButton);
    private readonly Button _refresh = Theme.Secondary("Refresh");
    private readonly Button _inspect = Theme.Secondary("Inspect…");
    private readonly ComboBox _filter = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 200 };
    private QuarantineListBody? _body;
    private string? _focusId;
    private int _version;

    public static void ShowFor(IWin32Window? owner, IGuardControl guard, string? focusId = null)
    {
        if (_open is { IsDisposed: false } existing)
        {
            existing._focusId = focusId ?? existing._focusId;
            existing.Reload();
            existing.WindowState = existing.WindowState == FormWindowState.Minimized ? FormWindowState.Normal : existing.WindowState;
            existing.Activate();
            return;
        }

        var form = new QuarantineForm(guard, focusId);
        _open = form;
        form.FormClosed += (_, _) => _open = null;
        if (owner is not null)
            form.Show(owner);
        else
            form.Show();
        form.Activate();
    }

    private QuarantineForm(IGuardControl guard, string? focusId)
    {
        _guard = guard;
        _focusId = focusId;
        Theme.Style(this);
        Text = ProductText.Name + " — Quarantine";
        ClientSize = new Size(1100, 700);
        MinimumSize = new Size(820, 520);

        var heading = Theme.Heading("Quarantine");
        heading.Dock = DockStyle.Top;
        heading.Padding = new Padding(12, 10, 12, 0);
        var intro = Theme.Body("Everything Serve and Protect quarantined or blocked, and what Windows Defender quarantined. Pick one or more rows, then choose what to do. "
            + "Allow puts it back and remembers it. Allow this one time puts it back and remembers nothing, so you are asked again next time. Ban and delete removes the file for good and blocks it if it comes back.");
        intro.Dock = DockStyle.Top;
        intro.Height = 66;
        intro.MaximumSize = new Size(0, 0);
        intro.Padding = new Padding(12, 4, 12, 0);

        _list.Dock = DockStyle.Fill;
        _list.View = View.Details;
        _list.FullRowSelect = true;
        _list.MultiSelect = true;
        _list.HideSelection = false;
        _list.BackColor = Theme.Card;
        _list.ForeColor = Theme.Text;
        _list.Columns.Add("When", 120);
        _list.Columns.Add("What", 330);
        _list.Columns.Add("Where", 330);
        _list.Columns.Add("Why", 240);
        _list.Columns.Add("Decided by", 120);
        _list.Columns.Add("Status", 150);
        _list.ShowItemToolTips = true;
        _list.Font = new Font("Segoe UI", 10F);
        foreach (var name in new[] { QuarantineFilter.ThreatsOnly, QuarantineFilter.WaitingForAnswer, QuarantineFilter.Everything })
            _filter.Items.Add(QuarantineView.FilterName(name));
        _filter.SelectedIndex = 0; // Threats only is the default: less clutter.
        _filter.SelectedIndexChanged += (_, _) => Render();
        var filterBar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(12, 2, 12, 2), BackColor = Theme.Background };
        var show = new Label { Text = "Show:", AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(0, 8, 6, 0) };
        var legend = new Label { Text = "Red = malware or a blocked program", AutoSize = true, ForeColor = Theme.Danger, Margin = new Padding(16, 8, 0, 0) };
        filterBar.Controls.AddRange(new Control[] { show, _filter, legend });
        _list.SelectedIndexChanged += (_, _) => OnSelection();

        _details.Dock = DockStyle.Bottom;
        _details.Height = 120;
        _details.Multiline = true;
        _details.ReadOnly = true;
        _details.ScrollBars = ScrollBars.Vertical;
        _details.BackColor = Theme.Background;
        _details.ForeColor = Theme.Text;
        _details.BorderStyle = BorderStyle.FixedSingle;

        _status.Dock = DockStyle.Bottom;
        _status.AutoSize = false;
        _status.Height = 44;
        _status.Padding = new Padding(12, 4, 12, 0);
        _status.ForeColor = Theme.Muted;

        _allow.Click += (_, _) => Act(QuarantineActions.Allow);
        _once.Click += (_, _) => Act(QuarantineActions.AllowOnce);
        _ban.Click += (_, _) => Act(QuarantineActions.Ban);
        _undo.Click += (_, _) => Act(QuarantineActions.UndoInstall);
        _keep.Click += (_, _) => Act(QuarantineActions.KeepInstall);
        _refresh.Click += (_, _) => Reload();
        _inspect.Click += (_, _) => InspectSelected();
        _list.DoubleClick += (_, _) => InspectSelected();
        _list.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Enter)
            {
                e.Handled = true;
                InspectSelected();
            }
        };
        var menu = new ContextMenuStrip();
        menu.Items.Add("Inspect (Surgery Room)…", null, (_, _) => InspectSelected());
        _list.ContextMenuStrip = menu;
        _list.MouseDown += (_, e) =>
        {
            if (e.Button == MouseButtons.Right)
            {
                var hit = _list.HitTest(e.Location);
                if (hit.Item is not null && !hit.Item.Selected)
                {
                    _list.SelectedItems.Clear();
                    hit.Item.Selected = true;
                }
            }
        };
        var close = Theme.Secondary("Close");
        close.Click += (_, _) => Close();

        var middle = new Panel { Dock = DockStyle.Fill, Padding = new Padding(12, 6, 12, 0) };
        middle.Controls.Add(_list);
        Controls.Add(middle);
        Controls.Add(filterBar);
        Controls.Add(_details);
        Controls.Add(_status);
        Controls.Add(Theme.ButtonRow(_inspect, _allow, _once, _ban, _undo, _keep, _refresh, close));
        Controls.Add(intro);
        Controls.Add(heading);
        OnSelection();
        Load += (_, _) => Reload();
    }

    private void InspectSelected()
    {
        var entry = Selected.FirstOrDefault();
        if (entry is null)
            return;
        ExaminationForm.Open(this, _guard, new InspectRequest(entry.Id, null, null, null, null), Reload);
    }

    private IEnumerable<QuarantineEntry> Selected => _list.SelectedItems.Cast<ListViewItem>().Select(item => item.Tag).OfType<QuarantineEntry>();

    private void OnSelection()
    {
        var chosen = Selected.ToList();
        _allow.Enabled = chosen.Any(item => item.Actions.Contains(QuarantineActions.Allow));
        _once.Enabled = chosen.Any(item => item.Actions.Contains(QuarantineActions.AllowOnce));
        _ban.Enabled = chosen.Any(item => item.Actions.Contains(QuarantineActions.Ban));
        _inspect.Enabled = chosen.Count > 0;
        _undo.Enabled = chosen.Any(item => item.Actions.Contains(QuarantineActions.UndoInstall));
        _keep.Enabled = chosen.Any(item => item.Actions.Contains(QuarantineActions.KeepInstall));
        _details.Text = chosen.Count switch
        {
            0 => "Select a row to see everything about it.",
            1 => Describe(chosen[0]),
            _ => chosen.Count + " rows selected.",
        };
    }

    private static string Describe(QuarantineEntry entry) =>
        entry.What + (entry.Count > 1 ? " (recorded " + entry.Count + " times)" : "") + "\r\nWhere: " + entry.Path + "\r\nWhen: " + (entry.When == default ? "earlier" : entry.When.ToString("yyyy-MM-dd HH:mm:ss"))
        + "\r\nWhy: " + entry.Reason + "\r\nDecided by: " + entry.DecidedBy + "\r\nStatus: " + entry.Status
        + (entry.DeletePath is not null ? "\r\nBan and delete would delete: " + entry.DeletePath : "")
        + (entry.Source == QuarantineSource.DefenderThreat && entry.Actions.Count > 0 ? "\r\nAllow and Allow this one time use Windows Defender's own restore after a warning. No Defender exclusion is added." : "");

    private async void Reload()
    {
        var version = ++_version;
        _status.ForeColor = Theme.Muted;
        _status.Text = "Reading the list…";
        try
        {
            var body = await Task.Run(() => _guard.QuarantineList());
            if (IsDisposed || version != _version)
                return;
            Fill(body);
        }
        catch (Exception ex)
        {
            if (IsDisposed)
                return;
            _status.ForeColor = Theme.Warn;
            _status.Text = "The list could not be read: " + ex.Message;
        }
    }

    private void Fill(QuarantineListBody body)
    {
        _body = body;
        Render();
    }

    private QuarantineFilter CurrentFilter => _filter.SelectedIndex switch
    {
        1 => QuarantineFilter.WaitingForAnswer,
        2 => QuarantineFilter.Everything,
        _ => QuarantineFilter.ThreatsOnly,
    };

    private void Render()
    {
        if (_body is not { } body)
            return;
        var keep = _list.SelectedItems.Cast<ListViewItem>().Select(item => (item.Tag as QuarantineEntry)?.Id).Where(id => id is not null).ToHashSet();
        var shown = QuarantineView.Apply(body.Entries, CurrentFilter);
        _list.BeginUpdate();
        _list.Items.Clear();
        ListViewItem? focus = null;
        foreach (var entry in shown)
        {
            var item = new ListViewItem(entry.When == default ? "earlier" : entry.When.ToString("MM-dd HH:mm")) { Tag = entry, ToolTipText = entry.Path };
            item.SubItems.Add(entry.What + (entry.Count > 1 ? "  (x" + entry.Count + ")" : ""));
            item.SubItems.Add(QuarantineView.WhereText(entry.Path));
            item.SubItems.Add(entry.Reason.Replace("\r\n", " ", StringComparison.Ordinal));
            item.SubItems.Add(entry.DecidedBy);
            item.SubItems.Add(entry.Status);
            if (entry.IsThreat)
            {
                item.ForeColor = Theme.Danger;
                item.Font = new Font(_list.Font, FontStyle.Bold);
            }
            else if (QuarantineView.NeedsReview(entry))
            {
                item.ForeColor = Theme.Warn;
            }

            _list.Items.Add(item);
            if (keep.Contains(entry.Id))
                item.Selected = true;
            if (_focusId is not null && entry.Id.Equals(_focusId, StringComparison.OrdinalIgnoreCase))
                focus = item;
        }

        _list.EndUpdate();
        if (focus is not null)
        {
            focus.Selected = true;
            focus.EnsureVisible();
            _focusId = null;
        }

        var waiting = body.Entries.Count(QuarantineView.NeedsReview);
        var threats = body.Entries.Count(item => item.IsThreat);
        _status.ForeColor = waiting > 0 || body.Note is not null ? Theme.Warn : Theme.Muted;
        _status.Text = shown.Count + " shown of " + body.Entries.Count + ". " + threats + " threat(s)." + (waiting > 0 ? " " + waiting + " waiting for your answer." : "")
            + (CurrentFilter != QuarantineFilter.Everything ? " Choose Everything to see resolved and allowed items." : "") + (body.Note is null ? "" : " " + body.Note);
        OnSelection();
    }

    private async void Act(string action)
    {
        var chosen = Selected.Where(item => item.Actions.Contains(action)).ToList();
        if (chosen.Count == 0)
        {
            MessageBox.Show(this, "Select a row that offers this first.", ProductText.Name);
            return;
        }

        var confirmed = new List<string>();
        if (!Confirm(action, chosen, confirmed))
            return;
        var ids = chosen.Select(item => item.Id).ToList();
        _list.Enabled = false;
        UseWaitCursor = true;
        _status.ForeColor = Theme.Muted;
        _status.Text = "Working…";
        try
        {
            QuarantineActReply reply;
            if (action is QuarantineActions.UndoInstall or QuarantineActions.KeepInstall)
            {
                var results = new List<QuarantineResult>();
                foreach (var entry in chosen)
                {
                    var journal = entry.Id["undo:".Length..];
                    var one = await Task.Run(() => _guard.UndoAnswer(journal, action));
                    results.AddRange(one.Results);
                }

                reply = new QuarantineActReply(results);
            }
            else
            {
                reply = await Task.Run(() => _guard.QuarantineAct(ids, action, confirmed));
            }

            var failed = reply.Results.Count(item => !item.Ok);
            MessageBox.Show(this, string.Join("\r\n\r\n", reply.Results.Select(item => (item.Ok ? "Done: " : "Not done: ") + item.Message)), ProductText.Name,
                MessageBoxButtons.OK, failed == 0 ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }
        catch (Exception ex)
        {
            Log.Error("Quarantine " + action + " failed. " + ex.Message);
            MessageBox.Show(this, "That did not work: " + ex.Message, ProductText.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            _list.Enabled = true;
            UseWaitCursor = false;
        }

        Reload();
    }

    /// <summary>Asks before anything is changed. A Defender restore needs its own warning, named after the threat.</summary>
    private bool Confirm(string action, List<QuarantineEntry> chosen, List<string> confirmedThreats)
    {
        switch (action)
        {
            case QuarantineActions.Ban:
                var files = chosen.Select(item => item.DeletePath is null ? item.What + " (no file to delete)" : item.DeletePath).ToList();
                return MessageBox.Show(this,
                    "Ban and delete " + chosen.Count + " item(s)?\r\n\r\nThese files are deleted for good (they do not go to the Recycle Bin) and remembered as banned by their hash, so they are stopped and deleted if they come back:\r\n\r\n"
                    + string.Join("\r\n", files.Take(15)) + (files.Count > 15 ? "\r\n…" : ""),
                    ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
            case QuarantineActions.UndoInstall:
                return MessageBox.Show(this, "Undo the install?\r\n\r\nThe original files are put back and what the install added is removed. Every file that is overwritten or deleted is saved first.",
                    ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
            case QuarantineActions.KeepInstall:
                return true;
            case QuarantineActions.KeepBlocked:
                return MessageBox.Show(this, "Leave " + chosen.Count + " item(s) blocked?\r\n\r\nThey stay out of action and remain in Quarantine, so you can allow them later.",
                    ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes;
        }

        var ordinary = chosen.Where(item => item.Source != QuarantineSource.DefenderThreat).ToList();
        if (ordinary.Count > 0)
        {
            var held = ordinary.All(item => item.Source is QuarantineSource.ScheduledTask or QuarantineSource.HeldChange);
            var text = action == QuarantineActions.Allow
                ? held
                    ? "Allow " + ordinary.Count + " item(s)?\r\n\r\nA scheduled task is turned back on when it is still there. A blocked program may run again. Windows programs such as PowerShell are not added to the trusted list."
                    : "Allow " + ordinary.Count + " item(s)?\r\n\r\nThey are put back and remembered as trusted (the program's folder and publisher), so they are not caught again."
                : "Allow " + ordinary.Count + " item(s) this one time?\r\n\r\nThey are put back now. Nothing is remembered: the next time they change something they are checked or asked about again.";
            if (MessageBox.Show(this, text, ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return false;
        }

        // Each Defender item gets its own warning. One that is not confirmed is left out and nothing is restored for it.
        var declined = new List<QuarantineEntry>();
        foreach (var entry in chosen.Where(item => item.Source == QuarantineSource.DefenderThreat))
        {
            var answer = MessageBox.Show(this, QuarantineRules.DefenderWarning(entry) + "\r\n\r\nRestore it anyway?", ProductText.Name + " — Defender warning",
                MessageBoxButtons.YesNo, MessageBoxIcon.Stop, MessageBoxDefaultButton.Button2);
            if (answer == DialogResult.Yes && entry.ThreatName is not null)
                confirmedThreats.Add(entry.ThreatName);
            else
                declined.Add(entry);
        }

        chosen.RemoveAll(declined.Contains);
        return chosen.Count > 0;
    }
}
