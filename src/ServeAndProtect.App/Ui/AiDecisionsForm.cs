using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Every AI auto-vet decision with its reason. The user can override: Restore undoes an AI block,
/// Block undoes an AI allow.
/// </summary>
internal sealed class AiDecisionsForm : Form
{
    private readonly IGuardControl? _guard;
    private readonly string? _guardKind;
    private readonly ListView _list = new();
    private readonly Label _status = new();
    private readonly Button _restore;
    private readonly Button _block;

    public AiDecisionsForm(IGuardControl? guard, GuardKind? onlyKind = null)
    {
        _guard = guard;
        _guardKind = onlyKind?.ToString();
        Theme.Style(this);
        Text = ProductText.Name + " — AI decisions" + (onlyKind is null ? "" : " (" + GuardText.Title(onlyKind.Value) + ")");
        ClientSize = new Size(1040, 600);
        var settings = AutoVetPolicy.FromIni(SetupIniStore.Load());
        var intro = Theme.Body("AI auto-vet is " + (settings.Enabled ? "ON" : "OFF") + ". When it is on, suspicious finds stay blocked while the AI engine from setup researches them. "
            + "It allows only with confidence " + settings.MinimumConfidence.ToString("0.00") + " or higher and never allows ransomware alarms, System Restore deletion or Defender detections. "
            + "If the AI fails or is unsure, you are asked as usual.");
        intro.Location = new Point(16, 12);
        intro.Size = new Size(1000, 48);
        intro.MaximumSize = new Size(1000, 0);
        _list.View = View.Details;
        _list.FullRowSelect = true;
        _list.Location = new Point(16, 64);
        _list.Size = new Size(1008, 436);
        _list.BackColor = Theme.Card;
        _list.ForeColor = Theme.Text;
        _list.Columns.Add("When", 130);
        _list.Columns.Add("Item", 250);
        _list.Columns.Add("Decision", 200);
        _list.Columns.Add("Reason", 300);
        _list.Columns.Add("You", 120);
        _list.SelectedIndexChanged += (_, _) => UpdateButtons();
        _list.DoubleClick += (_, _) => ShowSelected();
        _status.Location = new Point(16, 506);
        _status.Size = new Size(1008, 24);
        _status.ForeColor = Theme.Muted;
        var buttons = new FlowLayoutPanel { Location = new Point(16, 536), Size = new Size(1008, 56), BackColor = Theme.Background };
        var refresh = Theme.Secondary("Refresh");
        _restore = Theme.Secondary("Restore (undo AI block)");
        _block = Theme.Secondary("Block (undo AI allow)");
        var details = Theme.Secondary("Details…");
        refresh.Click += (_, _) => LoadItems();
        _restore.Click += (_, _) => Override("restore");
        _block.Click += (_, _) => Override("block");
        details.Click += (_, _) => ShowSelected();
        buttons.Controls.Add(refresh);
        buttons.Controls.Add(_restore);
        buttons.Controls.Add(_block);
        buttons.Controls.Add(details);
        Controls.Add(intro);
        Controls.Add(_list);
        Controls.Add(_status);
        Controls.Add(buttons);
        Shown += (_, _) => LoadItems();
    }

    private void LoadItems()
    {
        _list.Items.Clear();
        var records = AiVetter.Load()
            .Where(record => _guardKind is null || string.Equals(record.GuardKind, _guardKind, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(record => record.Time)
            .ToList();
        foreach (var record in records)
        {
            var item = new ListViewItem(record.Time.ToLocalTime().ToString("yyyy-MM-dd HH:mm")) { Tag = record };
            item.SubItems.Add(record.Title);
            item.SubItems.Add(record.Summary);
            item.SubItems.Add(record.Reason.Length > 0 ? record.Reason : record.Error ?? "");
            item.SubItems.Add(record.Overridden ?? "");
            if (record.Outcome == AutoVetOutcome.Block)
                item.ForeColor = Theme.Warn;
            _list.Items.Add(item);
        }

        _status.Text = records.Count == 0 ? "No AI decisions yet." : records.Count + " AI decision(s).";
        UpdateButtons();
    }

    private AiDecisionRecord? Selected => _list.SelectedItems.Count == 1 ? _list.SelectedItems[0].Tag as AiDecisionRecord : null;

    private void UpdateButtons()
    {
        var record = Selected;
        _restore.Enabled = _guard is not null && record?.Outcome == AutoVetOutcome.Block;
        _block.Enabled = _guard is not null && record?.Outcome == AutoVetOutcome.Trust;
    }

    private void ShowSelected()
    {
        if (Selected is not { } record)
            return;
        var text = record.Title + "\r\n" + (record.Path ?? record.ItemKey ?? "") + "\r\n\r\n" + record.Summary
            + "\r\nReason: " + record.Reason + (record.Error is null ? "" : "\r\nNote: " + record.Error)
            + "\r\nEngine: " + record.Provider + (record.Model is null ? "" : " " + record.Model)
            + (record.Sha256 is null ? "" : "\r\nSHA-256: " + record.Sha256)
            + (record.Overridden is null ? "" : "\r\n" + record.Overridden);
        MessageBox.Show(this, text, Text);
    }

    private void Override(string action)
    {
        if (Selected is not { } record || _guard is null)
            return;
        var question = action == "restore"
            ? "Undo the AI block and put \"" + record.Title + "\" back as trusted?"
            : "Undo the AI allow for \"" + record.Title + "\"? It will no longer be trusted.";
        if (MessageBox.Show(this, question, Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
            return;
        try
        {
            _status.Text = _guard.OverrideAiDecision(record.Id, action);
        }
        catch (Exception ex)
        {
            _status.Text = "Could not change it: " + ex.Message;
        }

        LoadItems();
    }

    /// <summary>Turns AI auto-vet on or off in settings.ini. Returns the new state.</summary>
    public static bool ToggleAutoVet(IWin32Window? owner)
    {
        var ini = SetupIniStore.Load();
        var turnOn = !ini.AiAutoVet;
        if (turnOn)
        {
            var settings = AutoVetPolicy.FromIni(ini) with { Enabled = true };
            if (AutoVetPolicy.PickProvider(settings, ini.AiProvidersChecked, provider => AiClient.IsReady(provider)) is null)
            {
                if (MessageBox.Show(owner, "AI auto-vet needs an AI account with a saved API key. Open AI accounts now?", ProductText.Name,
                        MessageBoxButtons.YesNo, MessageBoxIcon.Information) == DialogResult.Yes)
                {
                    using var form = new AiAccountsForm();
                    form.ShowDialog(owner);
                }

                ini = SetupIniStore.Load();
                if (AutoVetPolicy.PickProvider(settings, ini.AiProvidersChecked, provider => AiClient.IsReady(provider)) is null)
                    return false;
            }

            if (MessageBox.Show(owner,
                    "With AI auto-vet on, suspicious finds stay blocked while your AI engine researches them, then the AI decides: allow always, or keep blocked. "
                    + "Only facts are sent (publisher, signature, hash, path, download source, what changed), never passwords or file contents. "
                    + "Every AI block is emailed to you, and every decision can be undone in \"AI decisions\".\r\n\r\nTurn it on?",
                    ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return false;
        }

        ini.AiAutoVet = turnOn;
        SetupIniStore.Save(ini);
        Log.Info("AI auto-vet turned " + (turnOn ? "on." : "off."));
        return turnOn;
    }
}
