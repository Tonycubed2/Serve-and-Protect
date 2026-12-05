using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Defender's own built-in blocking: Controlled Folder Access, attack surface reduction rules and
/// Tamper Protection. Changes made here are Serve and Protect's own and are never flagged by the guards.
/// </summary>
internal sealed class DefenderProtectionForm : Form
{
    private readonly IGuardControl _engine;
    private readonly DefenderController _defender = new();
    private readonly Label _cfaState = new();
    private readonly ListView _folders = new();
    private readonly ListView _allowed = new();
    private readonly CheckedListBox _suggested = new();
    private readonly ListView _cfaBlocks = new();
    private readonly ListView _rules = new();
    private readonly ListView _asrEvents = new();
    private readonly Label _tamperState = new();
    private readonly Label _status = new();

    public DefenderProtectionForm(IGuardControl engine, int tab = 0)
    {
        _engine = engine;
        Theme.Style(this);
        Text = "Defender protection";
        ClientSize = new Size(1000, 680);
        var tabs = new TabControl { Location = new Point(12, 12), Size = new Size(976, 610) };
        tabs.TabPages.Add(ControlledFolderTab());
        tabs.TabPages.Add(AsrTab());
        tabs.TabPages.Add(TamperTab());
        tabs.SelectedIndex = Math.Clamp(tab, 0, 2);
        _status.Location = new Point(12, 630);
        _status.Size = new Size(976, 40);
        _status.ForeColor = Theme.Muted;
        Controls.Add(tabs);
        Controls.Add(_status);
        Shown += (_, _) => ReloadAll();
    }

    // ---------- Controlled Folder Access ----------

    private TabPage ControlledFolderTab()
    {
        var page = Page("Controlled Folder Access");
        var intro = Theme.Body("Controlled Folder Access is Defender's own ransomware block. Unknown programs cannot change files in protected folders; Defender stops the write before it happens. "
            + ControlledFolderAccess.DefaultFoldersNote + " Games that save into Documents may need to be allowed.");
        intro.Location = new Point(8, 8);
        intro.Size = new Size(940, 60);
        intro.MaximumSize = new Size(940, 0);
        _cfaState.Location = new Point(8, 70);
        _cfaState.Size = new Size(500, 26);
        _cfaState.ForeColor = Theme.Text;
        var on = Theme.Primary("Turn on");
        var off = Theme.Secondary("Turn off");
        on.Location = new Point(520, 66);
        off.Location = new Point(620, 66);
        on.Click += (_, _) => SetCfa(true);
        off.Click += (_, _) => SetCfa(false);
        Style(_folders, new Point(8, 104), new Size(300, 170), ("Extra protected folders", 280));
        Style(_allowed, new Point(318, 104), new Size(320, 170), ("Allowed programs", 300));
        _suggested.Location = new Point(648, 104);
        _suggested.Size = new Size(300, 140);
        _suggested.BackColor = Theme.Card;
        _suggested.ForeColor = Theme.Text;
        _suggested.CheckOnClick = true;
        var suggestedLabel = Theme.Body("Checked game programs and mod managers you may want to allow:");
        suggestedLabel.Location = new Point(648, 250);
        suggestedLabel.Size = new Size(300, 40);
        var allowSuggested = Theme.Secondary("Allow checked");
        allowSuggested.Location = new Point(648, 288);
        allowSuggested.Click += (_, _) => AllowPrograms(_suggested.CheckedItems.Cast<string>().ToList());
        var allowOther = Theme.Secondary("Allow a program…");
        allowOther.Location = new Point(318, 280);
        allowOther.Click += (_, _) => AllowOther();
        var removeAllowed = Theme.Secondary("Remove selected");
        removeAllowed.Location = new Point(468, 280);
        removeAllowed.Click += (_, _) => RemoveAllowed();
        Style(_cfaBlocks, new Point(8, 330), new Size(940, 200), ("Time", 140), ("Program blocked", 380), ("File it tried to change", 400));
        var allowBlocked = Theme.Secondary("Allow the selected blocked program");
        allowBlocked.Location = new Point(8, 538);
        allowBlocked.Click += (_, _) =>
        {
            if (_cfaBlocks.SelectedItems.Count > 0 && _cfaBlocks.SelectedItems[0].Tag is DefenderEvent ev && ev.Path is not null)
                AllowPrograms(new List<string> { ev.Path });
        };
        var ask = Theme.Secondary("Ask AI about the selected block");
        ask.Location = new Point(300, 538);
        ask.Click += (_, _) =>
        {
            if (_cfaBlocks.SelectedItems.Count > 0 && _cfaBlocks.SelectedItems[0].Tag is DefenderEvent ev)
                AiAskBar.ShowDialog(this, "Controlled Folder Access block", "Defender blocked " + ev.Path + " from changing " + ev.Target + " at " + ev.Time);
        };
        page.Controls.AddRange(new Control[] { intro, _cfaState, on, off, _folders, _allowed, _suggested, suggestedLabel, allowSuggested, allowOther, removeAllowed, _cfaBlocks, allowBlocked, ask });
        return page;
    }

    private void SetCfa(bool enabled)
    {
        if (!enabled && MessageBox.Show(this, "Turn off Controlled Folder Access? Defender will stop blocking unknown programs from changing your documents.", ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
            return;
        Run(() =>
        {
            _engine.Config.ControlledFolderAccessWanted = enabled;
            _engine.Config.Save();
            _engine.Guards.RunOwnChange(GuardKind.DefenderSettings, () => _defender.SetControlledFolderAccessAsync(enabled ? 1 : 0).GetAwaiter().GetResult());
            GuardJournal.Write(GuardKind.DefenderSettings, "You turned Controlled Folder Access " + (enabled ? "on." : "off."));
        });
    }

    private void AllowPrograms(IReadOnlyList<string> paths)
    {
        if (paths.Count == 0)
            return;
        Run(() =>
        {
            foreach (var path in paths)
            {
                _defender.AllowApplicationAsync(path).GetAwaiter().GetResult();
                if (!_engine.Config.ControlledFolderAllowedByUser.Contains(path, StringComparer.OrdinalIgnoreCase))
                    _engine.Config.ControlledFolderAllowedByUser.Add(path);
                GuardJournal.Write(GuardKind.DefenderSettings, "You allowed " + path + " through Controlled Folder Access.");
            }

            _engine.Config.Save();
        });
    }

    private void AllowOther()
    {
        using var dialog = new OpenFileDialog { Filter = "Programs (*.exe)|*.exe", Title = "Program to allow through Controlled Folder Access" };
        if (dialog.ShowDialog(this) == DialogResult.OK)
            AllowPrograms(new List<string> { dialog.FileName });
    }

    private void RemoveAllowed()
    {
        if (_allowed.SelectedItems.Count == 0)
            return;
        var path = _allowed.SelectedItems[0].Text;
        Run(() =>
        {
            _defender.RemoveAllowedApplicationAsync(path).GetAwaiter().GetResult();
            _engine.Config.ControlledFolderAllowedByUser.RemoveAll(item => item.Equals(path, StringComparison.OrdinalIgnoreCase));
            _engine.Config.Save();
            GuardJournal.Write(GuardKind.DefenderSettings, "You removed " + path + " from Controlled Folder Access.");
        });
    }

    // ---------- ASR ----------

    private TabPage AsrTab()
    {
        var page = Page("Attack surface reduction");
        var intro = Theme.Body("These Defender rules block common attack tricks inside Windows itself, before the program runs. Serve and Protect turns on a sensible set. "
            + "If a rule blocks something you need, set it to Audit (records only) or Off.");
        intro.Location = new Point(8, 8);
        intro.Size = new Size(940, 44);
        intro.MaximumSize = new Size(940, 0);
        Style(_rules, new Point(8, 56), new Size(940, 300), ("Rule", 520), ("Now", 110), ("Recommended", 110), ("Why", 600));
        var block = Theme.Secondary("Set selected to Block");
        var audit = Theme.Secondary("Set selected to Audit");
        var off = Theme.Secondary("Set selected to Off");
        var recommended = Theme.Primary("Apply recommended");
        var ask = Theme.Secondary("Ask AI about the selected rule");
        var flow = new FlowLayoutPanel { Location = new Point(8, 362), Size = new Size(940, 44), BackColor = Theme.Background };
        flow.Controls.AddRange(new Control[] { recommended, block, audit, off, ask });
        block.Click += (_, _) => SetSelectedRule(AsrMode.Block);
        audit.Click += (_, _) => SetSelectedRule(AsrMode.Audit);
        off.Click += (_, _) => SetSelectedRule(AsrMode.Off);
        recommended.Click += (_, _) => Run(() =>
        {
            var result = WindowsCommand.PowerShell(AsrRules.ApplyRecommendedScript());
            _engine.Config.RecommendedAsrWanted = true;
            _engine.Config.RecommendedAsrApplied = result.Code == 0;
            _engine.Config.Save();
            GuardJournal.Write(GuardKind.DefenderSettings, "You applied the recommended attack surface reduction rules.");
        });
        ask.Click += (_, _) =>
        {
            if (_rules.SelectedItems.Count > 0 && _rules.SelectedItems[0].Tag is AsrRule rule)
                AiAskBar.ShowDialog(this, "Defender attack surface reduction rule", rule.Name + " (" + rule.Id + ")\r\n" + rule.Why);
        };
        Style(_asrEvents, new Point(8, 412), new Size(940, 160), ("Time", 140), ("Result", 90), ("Rule", 300), ("Program", 400));
        page.Controls.AddRange(new Control[] { intro, _rules, flow, _asrEvents });
        return page;
    }

    private void SetSelectedRule(AsrMode mode)
    {
        if (_rules.SelectedItems.Count == 0 || _rules.SelectedItems[0].Tag is not AsrRule rule)
        {
            _status.Text = "Select a rule first.";
            return;
        }

        Run(() =>
        {
            var result = SystemQueries.SetAsr(rule.Id, mode);
            GuardJournal.Write(GuardKind.DefenderSettings, "You set \"" + rule.Name + "\" to " + AsrRules.Describe(mode) + (result.Code == 0 ? "." : ". Defender refused: " + result.StdErr.Trim()));
        });
    }

    // ---------- Tamper Protection ----------

    private TabPage TamperTab()
    {
        var page = Page("Tamper Protection");
        var intro = Theme.Body("Tamper Protection stops programs, including malware running as administrator, from changing Defender's settings. "
            + "No program can turn it on for you, by design. Turn it on yourself in Windows Security → Virus & threat protection → Manage settings.\r\n\r\n"
            + DefenderGuard.TamperExplanation);
        intro.Location = new Point(8, 8);
        intro.Size = new Size(940, 160);
        intro.MaximumSize = new Size(940, 0);
        _tamperState.Location = new Point(8, 180);
        _tamperState.Size = new Size(940, 30);
        _tamperState.ForeColor = Theme.Text;
        _tamperState.Font = new Font("Segoe UI", 12F, FontStyle.Bold);
        var open = Theme.Primary("Open Windows Security");
        open.Location = new Point(8, 220);
        open.Click += (_, _) =>
        {
            try
            {
                Process.Start(new ProcessStartInfo(DefenderGuard.TamperSettingsUri) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                _status.Text = ex.Message;
            }
        };
        var refresh = Theme.Secondary("Check again");
        refresh.Location = new Point(220, 220);
        refresh.Click += (_, _) => ReloadAll();
        page.Controls.AddRange(new Control[] { intro, _tamperState, open, refresh });
        return page;
    }

    // ---------- Loading ----------

    private void ReloadAll()
    {
        _status.Text = "Reading Defender settings…";
        _ = Task.Run(() =>
        {
            try
            {
                var cfa = _defender.ReadControlledFolderAccessAsync().GetAwaiter().GetResult();
                var (folders, allowed) = SystemQueries.ReadControlledFolders();
                var installed = new List<string>();
                try
                {
                    installed = InstalledProgramQuery.Load().Select(program => program.ExecutablePath).ToList();
                }
                catch (Exception ex)
                {
                    Log.Error(ex);
                }

                var suggested = ControlledFolderAccess.SuggestAllowed(_engine.Config.CheckedExecutables, installed, allowed);
                var cfaEvents = SystemQueries.ReadDefenderEvents(new[] { ControlledFolderAccess.BlockEventId }, 50);
                var asr = SystemQueries.ReadAsr();
                var asrEvents = SystemQueries.ReadDefenderEvents(new[] { 1121, 1122 }, 50);
                var tamper = SystemQueries.ReadTamperProtection();
                if (IsDisposed)
                    return;
                BeginInvoke(() => Fill(cfa, folders, allowed, suggested, cfaEvents, asr, asrEvents, tamper));
            }
            catch (Exception ex)
            {
                if (!IsDisposed)
                    BeginInvoke(() => _status.Text = "Defender could not be read: " + ex.Message);
            }
        });
    }

    private void Fill(int? cfa, IReadOnlyList<string> folders, IReadOnlyList<string> allowed, IReadOnlyList<string> suggested,
        IReadOnlyList<DefenderEvent> cfaEvents, Dictionary<string, AsrMode> asr, IReadOnlyList<DefenderEvent> asrEvents, bool? tamper)
    {
        _cfaState.Text = "Controlled Folder Access is " + cfa switch { 1 => "ON", 2 => "in audit mode (records only)", 0 => "OFF", _ => "unknown" } + ".";
        _cfaState.ForeColor = cfa == 1 ? Theme.Accent : Theme.Warn;
        Rows(_folders, folders.Select(folder => new[] { folder }));
        Rows(_allowed, allowed.Select(path => new[] { path }));
        _suggested.Items.Clear();
        foreach (var path in suggested)
            _suggested.Items.Add(path, true);
        _cfaBlocks.Items.Clear();
        foreach (var ev in cfaEvents)
        {
            var row = new ListViewItem(ev.Time.ToLocalTime().ToString("yyyy-MM-dd HH:mm")) { Tag = ev };
            row.SubItems.Add(ev.Path ?? "");
            row.SubItems.Add(ev.Target ?? "");
            _cfaBlocks.Items.Add(row);
        }

        _rules.Items.Clear();
        foreach (var rule in AsrRules.Recommended)
        {
            var now = AsrRules.ModeOf(asr, rule.Id);
            var row = new ListViewItem(rule.Name) { Tag = rule, ForeColor = now == rule.Recommended ? Theme.Text : Theme.Warn };
            row.SubItems.Add(AsrRules.Describe(now));
            row.SubItems.Add(AsrRules.Describe(rule.Recommended));
            row.SubItems.Add(rule.Why);
            _rules.Items.Add(row);
        }

        _asrEvents.Items.Clear();
        foreach (var ev in asrEvents)
        {
            var row = new ListViewItem(ev.Time.ToLocalTime().ToString("yyyy-MM-dd HH:mm")) { Tag = ev };
            row.SubItems.Add(ev.EventId == 1121 ? "Blocked" : "Audited");
            row.SubItems.Add(ev.RuleId is null ? "" : AsrRules.Find(ev.RuleId)?.Name ?? ev.RuleId);
            row.SubItems.Add(ev.Path ?? "");
            _asrEvents.Items.Add(row);
        }

        _tamperState.Text = tamper switch
        {
            true => "Tamper Protection is ON. Good. Checked programs get a temporary exclusion instead of pausing antivirus.",
            false => "Tamper Protection is OFF. Turn it on in Windows Security. Until then, antivirus pauses while a checked program runs.",
            _ => "Tamper Protection state could not be read.",
        };
        _tamperState.ForeColor = tamper == true ? Theme.Accent : Theme.Warn;
        _status.Text = "Read at " + DateTime.Now.ToString("HH:mm:ss") + ".";
    }

    private void Run(Action action)
    {
        _status.Text = "Working…";
        _ = Task.Run(() =>
        {
            string? error = null;
            try
            {
                _engine.Guards.RunOwnChange(GuardKind.DefenderSettings, action);
            }
            catch (Exception ex)
            {
                error = ex.Message;
            }

            if (IsDisposed)
                return;
            BeginInvoke(() =>
            {
                if (error is not null)
                    _status.Text = error;
                ReloadAll();
            });
        });
    }

    private static TabPage Page(string title) => new(title) { BackColor = Theme.Background, ForeColor = Theme.Text };

    private static void Style(ListView list, Point location, Size size, params (string Title, int Width)[] columns)
    {
        list.View = View.Details;
        list.FullRowSelect = true;
        list.Location = location;
        list.Size = size;
        list.BackColor = Theme.Card;
        list.ForeColor = Theme.Text;
        foreach (var (title, width) in columns)
            list.Columns.Add(title, width);
    }

    private static void Rows(ListView list, IEnumerable<string[]> rows)
    {
        list.Items.Clear();
        foreach (var cells in rows)
        {
            var row = new ListViewItem(cells[0]);
            foreach (var cell in cells.Skip(1))
                row.SubItems.Add(cell);
            list.Items.Add(row);
        }
    }
}
