using System.Diagnostics;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// The Examination window ("Surgery Room"): everything about one alert or Quarantine item, tools to look closer
/// (folder, hash, VirusTotal, refresh, AI analysis) and the actions that apply to it. Opened by clicking a corner
/// notice, or by double-clicking, pressing Enter or choosing Inspect in the Quarantine window.
/// </summary>
internal sealed class ExaminationForm : Form
{
    private readonly IGuardControl _guard;
    private InspectRequest _request;
    private InspectionReport? _report;
    private readonly Action? _changed;

    private readonly Label _badge = new() { AutoSize = true, Font = new Font("Segoe UI", 9.5F, FontStyle.Bold), Padding = new Padding(8, 3, 8, 3), Margin = new Padding(0, 4, 10, 0) };
    private readonly Label _title = new() { AutoSize = true, Font = new Font("Segoe UI", 13F, FontStyle.Bold), Margin = new Padding(0, 2, 0, 0) };
    private readonly Label _subtitle = new() { AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(0, 2, 0, 0) };
    private readonly TabControl _tabs = new() { Dock = DockStyle.Fill };
    private readonly TextBox _overview = ReadBox();
    private readonly TextBox _file = ReadBox();
    private readonly TextBox _context = ReadBox();
    private readonly TextBox _raw = ReadBox();
    private readonly ListBox _related = new() { Dock = DockStyle.Fill, BackColor = Theme.Card, ForeColor = Theme.Text, IntegralHeight = false };
    private readonly TextBox _ai = ReadBox();
    private readonly Label _aiStatus = new() { AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(8, 8, 0, 0) };
    private readonly Button _askAi = Theme.Primary("Ask AI to analyze");
    private readonly FlowLayoutPanel _actions = new() { Dock = DockStyle.Bottom, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, FlowDirection = FlowDirection.LeftToRight, WrapContents = true, Padding = new Padding(10, 6, 10, 8), BackColor = Theme.Background };
    private readonly Label _status = new() { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(12, 4, 12, 6), ForeColor = Theme.Muted };
    private CancellationTokenSource? _aiCancel;
    private int _version;

    /// <summary>Raised after an action changed something, so the Quarantine list can refresh.</summary>
    public event Action? Changed;

    public ExaminationForm(IGuardControl guard, InspectRequest request, Action? changed = null)
    {
        _guard = guard;
        _request = request;
        _changed = changed;
        Theme.Style(this);
        Text = ProductText.Name + " — Examination (Surgery Room)";
        ClientSize = new Size(980, 760);
        MinimumSize = new Size(760, 560);

        var header = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, FlowDirection = FlowDirection.LeftToRight, WrapContents = false, Padding = new Padding(12, 10, 12, 6), BackColor = Theme.Background };
        var titles = new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, FlowDirection = FlowDirection.TopDown, WrapContents = false, Margin = new Padding(0) };
        titles.Controls.Add(_title);
        titles.Controls.Add(_subtitle);
        header.Controls.Add(_badge);
        header.Controls.Add(titles);

        _tabs.Controls.Add(Page("Overview", _overview));
        _tabs.Controls.Add(Page("File", _file));
        _tabs.Controls.Add(Page("Install, Defender and records", _context));
        var relatedPage = new TabPage("Related") { BackColor = Theme.Background, Padding = new Padding(6) };
        relatedPage.Controls.Add(_related);
        _tabs.Controls.Add(relatedPage);
        _tabs.Controls.Add(Page("Raw details", _raw));

        _related.DoubleClick += (_, _) => OpenRelated();
        _related.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Enter)
                OpenRelated();
        };

        var aiPanel = new Panel { Dock = DockStyle.Bottom, Height = 190, Padding = new Padding(12, 4, 12, 4), BackColor = Theme.Background };
        var aiBar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, BackColor = Theme.Background };
        _askAi.Click += async (_, _) => await AnalyzeAsync();
        aiBar.Controls.Add(_askAi);
        aiBar.Controls.Add(_aiStatus);
        _ai.Dock = DockStyle.Fill;
        _ai.Text = "Press \"Ask AI to analyze\" for a plain-English assessment: risk level, what it likely is, and a recommended action.";
        aiPanel.Controls.Add(_ai);
        aiPanel.Controls.Add(aiBar);

        var tools = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, FlowDirection = FlowDirection.LeftToRight, WrapContents = true, Padding = new Padding(10, 4, 10, 2), BackColor = Theme.Background };
        tools.Controls.Add(Tool("Open folder", OpenFolder));
        tools.Controls.Add(Tool("Copy path", () => Copy(_report?.File?.Path ?? _report?.Entry?.Path, "Path")));
        tools.Controls.Add(Tool("Copy SHA-256", () => Copy(_report?.File?.Sha256, "SHA-256")));
        tools.Controls.Add(Tool("Check on VirusTotal", VirusTotal));
        tools.Controls.Add(Tool("Refresh", Reload));
        tools.Controls.Add(Tool("Show in Quarantine", ShowInQuarantine));

        Controls.Add(_tabs);
        Controls.Add(aiPanel);
        Controls.Add(tools);
        Controls.Add(_actions);
        Controls.Add(_status);
        Controls.Add(header);
        Load += (_, _) => Reload();
        Resize += (_, _) => FitStatus();
        FormClosed += (_, _) => _aiCancel?.Cancel();
        FitStatus();
    }

    private void FitStatus() => _status.MaximumSize = new Size(Math.Max(120, ClientSize.Width), 0);

    /// <summary>For tests: fills the window from a report without waiting for the live inspect call.</summary>
    internal void ApplyReportForTest(InspectionReport report)
    {
        _report = report;
        Fill(report);
        FitStatus();
    }

    private static TextBox ReadBox() => new()
    {
        Dock = DockStyle.Fill,
        Multiline = true,
        ReadOnly = true,
        ScrollBars = ScrollBars.Vertical,
        BackColor = Theme.Card,
        ForeColor = Theme.Text,
        BorderStyle = BorderStyle.FixedSingle,
        Font = new Font("Segoe UI", 10F),
    };

    private static TabPage Page(string title, Control content)
    {
        var page = new TabPage(title) { BackColor = Theme.Background, Padding = new Padding(6) };
        page.Controls.Add(content);
        return page;
    }

    private static Button Tool(string text, Action click)
    {
        var button = Theme.Secondary(text);
        button.Click += (_, _) =>
        {
            try { click(); } catch (Exception ex) { MessageBox.Show(ex.Message, ProductText.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        };
        return button;
    }

    /// <summary>Opens (or re-targets) the Examination window for an item or a notice.</summary>
    public static void Open(IWin32Window? owner, IGuardControl guard, InspectRequest request, Action? changed = null)
    {
        var form = new ExaminationForm(guard, request, changed);
        if (changed is not null)
            form.Changed += changed;
        form.Show();
        if (form.WindowState == FormWindowState.Minimized)
            form.WindowState = FormWindowState.Normal;
        form.Activate();
        form.BringToFront();
    }

    /// <summary>Shows a different item in this window.</summary>
    public void ShowRequest(InspectRequest request)
    {
        _request = request;
        Reload();
        Activate();
    }

    private async void Reload()
    {
        var version = ++_version;
        _status.ForeColor = Theme.Muted;
        _status.Text = "Reading the details…";
        try
        {
            var request = _request;
            var report = await Task.Run(() => _guard.Inspect(request));
            if (IsDisposed || version != _version)
                return;
            _report = report;
            Fill(report);
        }
        catch (Exception ex)
        {
            if (IsDisposed)
                return;
            _status.ForeColor = Theme.Warn;
            _status.Text = "The details could not be read: " + ex.Message;
        }
    }

    private void Fill(InspectionReport report)
    {
        var entry = report.Entry;
        var severity = InspectionPresenter.SeverityOf(entry, _request.Title ?? "");
        _badge.Text = InspectionPresenter.SeverityText(severity);
        _badge.BackColor = severity switch { InspectionPresenter.Severity.Danger => Theme.Danger, InspectionPresenter.Severity.Warning => Theme.Warn, _ => Theme.Accent };
        _badge.ForeColor = Color.FromArgb(8, 20, 16);
        _title.Text = report.Title;
        _subtitle.Text = entry is null
            ? "Notice" + (string.IsNullOrWhiteSpace(_request.Title) ? "" : ": " + _request.Title)
            : InspectionPresenter.SourceName(entry.Source) + "   |   " + entry.Status + "   |   " + (entry.When == default ? "time not recorded" : entry.When.ToString("yyyy-MM-dd HH:mm:ss"))
                + "   |   decided by " + entry.DecidedBy + (entry.Count > 1 ? "   |   recorded " + entry.Count + " times" : "");

        var overview = new List<string>();
        if (entry is not null)
        {
            overview.Add("What: " + entry.What);
            overview.Add("Kind: " + InspectionPresenter.SourceName(entry.Source));
            overview.Add("Status: " + entry.Status);
            overview.Add("Decided by: " + entry.DecidedBy);
            overview.Add("Where: " + entry.Path);
            overview.Add("");
            overview.Add("Why / what triggered it:");
            overview.Add(entry.Reason);
            if (entry.ThreatName is not null)
                overview.Add("\r\nDefender threat name: " + entry.ThreatName);
            if (entry.DeletePath is not null)
                overview.Add("\r\nBan and delete would delete: " + entry.DeletePath);
        }

        if (!string.IsNullOrWhiteSpace(report.NoticeBody))
        {
            overview.Add("");
            overview.Add("Notice" + (string.IsNullOrWhiteSpace(_request.Title) ? "" : " (" + _request.Title + ")") + ":");
            overview.Add(report.NoticeBody);
        }

        if (entry is null && string.IsNullOrWhiteSpace(report.NoticeBody))
            overview.Add("There is no Quarantine item for this notice.");
        if (report.AiDecision is not null)
        {
            overview.Add("");
            overview.Add("Earlier AI decision: " + report.AiDecision);
        }

        if (report.Note is not null)
        {
            overview.Add("");
            overview.Add(report.Note);
        }

        _overview.Text = string.Join("\r\n", overview);
        _file.Text = InspectionPresenter.FileText(report.File);
        var context = report.InstallDetails.Concat(report.DefenderDetails).ToList();
        _context.Text = context.Count == 0 ? "No install record, Defender details or stored record applies to this item." : string.Join("\r\n", context);
        _raw.Text = report.Raw;

        _related.Items.Clear();
        foreach (var other in report.Related)
            _related.Items.Add(new RelatedItem(other));
        if (report.Related.Count == 0)
            _related.Items.Add("No other rows are about the same file.");

        BuildActions(report);
        _status.ForeColor = Theme.Muted;
        _status.Text = "Read at " + DateTime.Now.ToString("HH:mm:ss") + ". Leave alone closes this window and changes nothing.";
    }

    private sealed record RelatedItem(QuarantineEntry Entry)
    {
        public override string ToString() => (Entry.When == default ? "earlier" : Entry.When.ToString("MM-dd HH:mm")) + "  " + Entry.What + "  [" + Entry.Status + "]  " + Entry.Path;
    }

    private void OpenRelated()
    {
        if (_related.SelectedItem is RelatedItem item)
            ShowRequest(new InspectRequest(item.Entry.Id, null, null, null, null));
    }

    private void BuildActions(InspectionReport report)
    {
        _actions.Controls.Clear();
        foreach (var action in report.Actions)
        {
            var label = InspectAction.Label(action, report.Entry?.Source ?? QuarantineSource.Setting);
            var button = action is InspectAction.Allow or InspectAction.UndoInstall or InspectAction.CreateRestorePoint ? Theme.Primary(label) : Theme.Secondary(label);
            if (InspectAction.IsDestructive(action))
                button.ForeColor = Theme.Danger;
            var captured = action;
            button.Click += async (_, _) => await ActAsync(captured);
            button.Margin = new Padding(0, 4, 8, 4);
            _actions.Controls.Add(button);
        }
    }

    private async Task ActAsync(string action)
    {
        if (action == InspectAction.LeaveAlone)
        {
            Close();
            return;
        }

        if (action == InspectAction.CreateRestorePoint)
        {
            await CreateRestorePointAsync();
            return;
        }

        var report = _report;
        var entry = report?.Entry;
        if (report is null || entry is null)
            return;
        if (!Confirm(action, entry, report))
            return;

        UseWaitCursor = true;
        _actions.Enabled = false;
        _status.ForeColor = Theme.Muted;
        _status.Text = "Working…";
        try
        {
            QuarantineActReply reply;
            if (action is QuarantineActions.UndoInstall or QuarantineActions.KeepInstall)
                reply = await Task.Run(() => _guard.UndoAnswer(entry.Id["undo:".Length..], action));
            else if (action == InspectAction.DeleteFile)
                reply = await Task.Run(() => _guard.InspectDelete(entry.Id));
            else
            {
                var confirmed = entry.Source == QuarantineSource.DefenderThreat && entry.ThreatName is not null ? new List<string> { entry.ThreatName } : null;
                reply = await Task.Run(() => _guard.QuarantineAct(new List<string> { entry.Id }, action, confirmed));
            }

            var failed = reply.Results.Count(item => !item.Ok);
            MessageBox.Show(this, string.Join("\r\n\r\n", reply.Results.Select(item => (item.Ok ? "Done: " : "Not done: ") + item.Message)), ProductText.Name,
                MessageBoxButtons.OK, failed == 0 ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }
        catch (Exception ex)
        {
            Log.Error("Examination " + action + " failed. " + ex.Message);
            MessageBox.Show(this, "That did not work: " + ex.Message, ProductText.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            UseWaitCursor = false;
            _actions.Enabled = true;
        }

        Changed?.Invoke();
        _changed?.Invoke();
        Reload();
    }

    private async Task CreateRestorePointAsync()
    {
        UseWaitCursor = true;
        _actions.Enabled = false;
        _status.ForeColor = Theme.Muted;
        _status.Text = RestorePointCreation.InProgressText;
        FitStatus();
        try
        {
            var reply = await RestorePointPrompt.CreateAsync(_guard);
            if (IsDisposed)
                return;
            _status.ForeColor = reply.Ok ? Theme.Accent : Theme.Warn;
            _status.Text = reply.Message;
            FitStatus();
            RestorePointPrompt.ShowResult(this, reply);
        }
        catch (Exception ex)
        {
            Log.Error("Creating a restore point failed. " + ex.Message);
            if (!IsDisposed)
            {
                _status.ForeColor = Theme.Warn;
                _status.Text = "That did not work: " + ex.Message;
                FitStatus();
                MessageBox.Show(this, "That did not work: " + ex.Message, ProductText.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
        finally
        {
            if (!IsDisposed)
            {
                UseWaitCursor = false;
                _actions.Enabled = true;
            }
        }
    }

    private bool Confirm(string action, QuarantineEntry entry, InspectionReport report)
    {
        var file = report.File?.Path ?? entry.DeletePath ?? entry.Path;
        switch (action)
        {
            case InspectAction.Ban:
                return MessageBox.Show(this, "Ban and delete?\r\n\r\n" + (entry.DeletePath ?? file) + "\r\n\r\nThe file is deleted for good (not to the Recycle Bin) and remembered as banned by its hash, so it is stopped and deleted if it comes back.",
                    ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
            case InspectAction.DeleteFile:
                return MessageBox.Show(this, "Delete this file?\r\n\r\n" + file + "\r\n\r\nIt is deleted for good (not to the Recycle Bin). It is NOT banned, so it can come back.",
                    ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
            case InspectAction.UndoInstall:
                return MessageBox.Show(this, "Undo the install?\r\n\r\nThe original files are put back and what the install added is removed. Every file that is overwritten or deleted is saved first.",
                    ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
            case InspectAction.Allow:
            case InspectAction.AllowOnce:
                if (entry.Source == QuarantineSource.DefenderThreat)
                    return MessageBox.Show(this, QuarantineRules.DefenderWarning(entry) + "\r\n\r\nRestore it anyway?", ProductText.Name + " — Defender warning",
                        MessageBoxButtons.YesNo, MessageBoxIcon.Stop, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
                var text = action == InspectAction.Allow
                    ? "Allow and remember?\r\n\r\nIt is put back and remembered as trusted, so it is not caught again."
                    : "Allow this one time?\r\n\r\nIt is put back now. Nothing is remembered: the next time it changes something it is checked or asked about again.";
                return MessageBox.Show(this, text, ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes;
            default:
                return true;
        }
    }

    private void OpenFolder()
    {
        var path = _report?.File?.Path ?? _report?.Entry?.Path;
        if (string.IsNullOrWhiteSpace(path) || path[1] != ':')
        {
            MessageBox.Show(this, "This item does not name a file or folder.", ProductText.Name);
            return;
        }

        if (File.Exists(path))
            Process.Start(new ProcessStartInfo("explorer.exe", "/select,\"" + path + "\"") { UseShellExecute = true });
        else
        {
            var folder = Directory.Exists(path) ? path : Path.GetDirectoryName(path);
            if (folder is not null && Directory.Exists(folder))
                Process.Start(new ProcessStartInfo("explorer.exe", "\"" + folder + "\"") { UseShellExecute = true });
            else
                MessageBox.Show(this, "Neither the file nor its folder is there now:\r\n" + path, ProductText.Name);
        }
    }

    private void Copy(string? text, string what)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            _status.Text = what + " is not available for this item.";
            return;
        }

        Clipboard.SetText(text);
        _status.Text = what + " copied.";
    }

    private void VirusTotal()
    {
        var url = InspectionPresenter.VirusTotalUrl(_report?.File?.Sha256);
        if (url is null)
        {
            MessageBox.Show(this, "There is no SHA-256 hash for this item, because the file is not there now.", ProductText.Name);
            return;
        }

        Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
    }

    private void ShowInQuarantine() => QuarantineForm.ShowFor(null, _guard, _report?.Entry?.Id);

    private async Task AnalyzeAsync()
    {
        var report = _report;
        if (report is null)
            return;
        var ini = SetupIniStore.Load();
        var provider = ini.AiProvidersChecked
            .Select(name => Enum.TryParse<AiProvider>(name, true, out var parsed) ? parsed : (AiProvider?)null)
            .Where(item => item is not null)
            .Select(item => item!.Value)
            .Concat(AiProviderCatalog.All)
            .Distinct()
            .FirstOrDefault(item => AiClient.IsReady(item, ini), (AiProvider)(-1));
        if ((int)provider < 0)
        {
            _ai.Text = "No AI engine is set up yet. Open AI accounts from the tray menu to add a key or switch on a local engine, then try again.";
            _aiStatus.Text = "AI is not set up.";
            return;
        }

        _aiCancel?.Cancel();
        _aiCancel = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var token = _aiCancel.Token;
        _askAi.Enabled = false;
        var name = AiProviderCatalog.DisplayName(provider);
        _aiStatus.Text = "Asking " + name + "…";
        _ai.Text = "Waiting for " + name + "…";
        try
        {
            var settings = await AiClient.ResolveAsync(provider, token);
            var session = AiClient.NewSession(settings);
            var prompt = InspectionAi.Prompt(report);
            var error = await Task.Run(() => session.SendAsync(prompt, InspectionAi.System, token), token);
            if (IsDisposed)
                return;
            var answer = session.Snapshot().LastOrDefault(message => message.Role == AiRole.Assistant)?.Text;
            if (error is not null || string.IsNullOrWhiteSpace(answer))
            {
                _ai.Text = name + " did not answer. " + (error ?? "The answer was empty.");
                _aiStatus.Text = name + " did not answer.";
                return;
            }

            var risk = InspectionAi.RiskOf(answer);
            _ai.Text = answer.Trim();
            _aiStatus.Text = name + " (" + session.Settings.Model + ") answered" + (risk is null ? "." : ". Risk: " + risk + ".");
            _aiStatus.ForeColor = risk switch { "High" => Theme.Danger, "Medium" => Theme.Warn, "Low" => Theme.Accent, _ => Theme.Muted };
        }
        catch (OperationCanceledException)
        {
            if (!IsDisposed)
                _aiStatus.Text = "The AI request was stopped or took too long.";
        }
        catch (Exception ex)
        {
            if (!IsDisposed)
            {
                _ai.Text = name + " could not be asked: " + SecretRedactor.Redact(ex.Message);
                _aiStatus.Text = name + " did not answer.";
            }
        }
        finally
        {
            if (!IsDisposed)
                _askAi.Enabled = true;
        }
    }
}
