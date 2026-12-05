using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Ask AI, inside Serve and Protect (modelled on ReSaver Plus's AI chat). A real conversation with the engine set
/// up in AI accounts: follow-up questions keep the history, and the AI can call read-only tools (file details,
/// recent guard events) while it researches; each tool call shows in the chat. No web browser is ever opened.
/// Without a usable engine the bar offers to open AI accounts.
/// </summary>
internal sealed class AiAskBar : Panel
{
    private const string System =
        "You help the user of Serve and Protect, a Windows add-on to Microsoft Defender, understand something it intercepted or "
        + "answer their security questions. Research with web search when it is available and with the tools (get_file_details, "
        + "list_recent_events). Answer plainly and briefly: is it likely safe, and what should they do. Never ask for passwords, "
        + "tokens or file contents.";

    /// <summary>Where list_recent_events reads from (the service connection or the local guard). Set by the tray.</summary>
    public static Func<IGuardMonitor?> Monitor { get; set; } = () => null;

    private readonly Func<string> _kind;
    private readonly Func<string> _details;
    private readonly ComboBox _provider;
    private readonly Button _ask;
    private readonly Button _stop;
    private readonly Label _note;
    private readonly TextBox _conversation;
    private readonly TextBox _followUp;
    private readonly Button _send;
    private AiChatSession? _session;
    private CancellationTokenSource? _cancel;
    private bool _busy;

    public AiAskBar(Func<string> kind, Func<string> details)
    {
        _kind = kind;
        _details = details;
        Height = 220;
        BackColor = Theme.Background;

        var top = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 36, FlowDirection = FlowDirection.LeftToRight, WrapContents = false, BackColor = Theme.Background };
        _provider = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 190, BackColor = Theme.Card, ForeColor = Theme.Text };
        _provider.SelectedIndexChanged += (_, _) => _session = null;
        _ask = Theme.Secondary(HasContext ? "Ask AI about this" : "New chat");
        _ask.Click += async (_, _) => await StartAsync();
        _stop = Theme.Secondary("Stop");
        _stop.Enabled = false;
        _stop.Click += (_, _) => _cancel?.Cancel();
        var accounts = Theme.Secondary("AI accounts…");
        accounts.Click += (_, _) => OpenAccounts();
        top.Controls.Add(_provider);
        top.Controls.Add(_ask);
        top.Controls.Add(_stop);
        top.Controls.Add(accounts);

        _note = new Label { Dock = DockStyle.Top, Height = 22, ForeColor = Theme.Muted, AutoEllipsis = true };

        var bottom = new Panel { Dock = DockStyle.Bottom, Height = 30, BackColor = Theme.Background };
        _followUp = new TextBox { Dock = DockStyle.Fill, BackColor = Theme.Card, ForeColor = Theme.Text, PlaceholderText = HasContext ? "Ask a follow-up question…" : "Type a question and press Enter…" };
        _followUp.Enabled = !HasContext;
        _followUp.KeyDown += async (_, e) =>
        {
            if (e.KeyCode == Keys.Enter)
            {
                e.SuppressKeyPress = true;
                await FollowUpAsync();
            }
        };
        _send = Theme.Secondary("Send");
        _send.Dock = DockStyle.Right;
        _send.Width = 80;
        _send.Enabled = !HasContext;
        _send.Click += async (_, _) => await FollowUpAsync();
        bottom.Controls.Add(_followUp);
        bottom.Controls.Add(_send);

        _conversation = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            BackColor = Theme.Card,
            ForeColor = Theme.Text,
            BorderStyle = BorderStyle.None,
        };

        Controls.Add(_conversation);
        Controls.Add(bottom);
        Controls.Add(_note);
        Controls.Add(top);
        LoadProviders();
    }

    private bool HasContext => _kind().Length > 0;

    public static void ShowDialog(IWin32Window? owner, string kind, string details)
    {
        using var form = new Form();
        Theme.Style(form);
        form.Text = ProductText.Name + " — Ask AI" + (kind.Length > 0 ? " about this" : "");
        form.FormBorderStyle = FormBorderStyle.Sizable;
        form.MinimizeBox = false;
        form.ClientSize = new Size(760, 560);
        var bar = new AiAskBar(() => kind, () => details) { Dock = DockStyle.Fill };
        form.Controls.Add(bar);
        if (kind.Length > 0)
            form.Shown += async (_, _) => await bar.StartAsync();
        form.FormClosed += (_, _) => bar._cancel?.Cancel();
        form.ShowDialog(owner);
    }

    /// <summary>A free chat window (tray menu "Ask AI…").</summary>
    public static void ShowChat(IWin32Window? owner) => ShowDialog(owner, "", "");

    private void LoadProviders()
    {
        _provider.Items.Clear();
        var ini = SetupIniStore.Load();
        var ordered = ini.AiProvidersChecked
            .Select(name => Enum.TryParse<AiProvider>(name, true, out var provider) ? provider : (AiProvider?)null)
            .Where(provider => provider is not null)
            .Select(provider => provider!.Value)
            .Concat(AiProviderCatalog.All)
            .Distinct()
            .ToList();
        foreach (var provider in ordered)
            _provider.Items.Add(new ProviderItem(provider, AiClient.IsReady(provider, ini), ini.AiModel(provider)));
        var ready = _provider.Items.Cast<ProviderItem>().FirstOrDefault(item => item.Ready);
        _provider.SelectedItem = ready ?? _provider.Items.Cast<ProviderItem>().FirstOrDefault();
        _session = null;
        _note.Text = ready is null
            ? "No AI engine is set up yet. Open AI accounts to add a key or switch on a local engine; answers then appear right here."
            : "Questions go to " + AiProviderCatalog.DisplayName(ready.Provider) + ". Only the facts shown here are sent; never passwords, tokens or file contents. Log: logs\\ai.log";
    }

    private sealed record ProviderItem(AiProvider Provider, bool Ready, string Model)
    {
        public override string ToString() => AiProviderCatalog.DisplayName(Provider) + (Ready ? "" : " (not set up)");
    }

    private AiProvider? SelectedReady()
    {
        if (_provider.SelectedItem is not ProviderItem item)
            return null;
        if (AiClient.IsReady(item.Provider))
            return item.Provider;
        var name = AiProviderCatalog.DisplayName(item.Provider);
        Append("Serve and Protect", name + " is not set up on this PC, so nothing was sent. Open AI accounts to add a key (or switch on a local engine); answers then appear right here.");
        _note.Text = name + " is not set up.";
        if (MessageBox.Show(FindForm(), name + " is not set up. Open AI accounts now?", ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Information) == DialogResult.Yes)
            OpenAccounts();
        return AiClient.IsReady(item.Provider) ? item.Provider : null;
    }

    private void OpenAccounts()
    {
        using (var form = new AiAccountsForm())
            form.ShowDialog(FindForm());
        var selected = (_provider.SelectedItem as ProviderItem)?.Provider;
        LoadProviders();
        if (selected is AiProvider keep && _provider.Items.Cast<ProviderItem>().FirstOrDefault(item => item.Provider == keep && item.Ready) is { } match)
            _provider.SelectedItem = match;
    }

    public async Task StartAsync()
    {
        if (_busy)
            return;
        _session = null;
        _conversation.Clear();
        if (!HasContext)
        {
            _followUp.Enabled = _send.Enabled = true;
            _followUp.Focus();
            return;
        }

        await SendAsync(AiReview.Question(_kind(), _details()));
    }

    private async Task FollowUpAsync()
    {
        var text = _followUp.Text.Trim();
        if (_busy || text.Length == 0)
            return;
        _followUp.Clear();
        await SendAsync(SecretRedactor.Redact(text));
    }

    private async Task SendAsync(string text)
    {
        if (SelectedReady() is not AiProvider provider)
            return;
        var name = AiProviderCatalog.DisplayName(provider);
        _busy = true;
        _ask.Enabled = _send.Enabled = _followUp.Enabled = _provider.Enabled = false;
        _stop.Enabled = true;
        _cancel = new CancellationTokenSource();
        try
        {
            if (_session is null || _session.Settings.Provider != provider)
            {
                _note.Text = "Connecting to " + name + "…";
                var settings = await AiClient.ResolveAsync(provider, _cancel.Token);
                _session = AiClient.NewSession(settings);
                var tools = new AiTools(Monitor);
                _session.Tools.AddRange(tools.ForChat);
                _session.Executor = tools.ExecuteAsync;
                _session.Changed += () =>
                {
                    if (!IsDisposed && IsHandleCreated)
                        BeginInvoke(Render);
                };
            }

            var session = _session;
            var error = await Task.Run(() => session.SendAsync(text, System, _cancel.Token));
            Render();
            _note.Text = error is null
                ? name + " (" + session.Settings.Model + ") answered." + (session.Settings.WebSearch ? " Web search was requested." : "")
                : name + " did not answer.";
        }
        catch (Exception ex)
        {
            Append("Serve and Protect", name + " could not be asked: " + SecretRedactor.Redact(ex.Message));
            _note.Text = name + " did not answer.";
        }
        finally
        {
            _busy = false;
            _ask.Enabled = _send.Enabled = _followUp.Enabled = _provider.Enabled = true;
            _stop.Enabled = false;
            _ask.Text = HasContext ? "Start over" : "New chat";
        }
    }

    /// <summary>Draws the whole conversation from the session, ReSaver style: who said what, and each tool the AI used.</summary>
    private void Render()
    {
        if (_session is null)
            return;
        var name = AiProviderCatalog.DisplayName(_session.Settings.Provider);
        var builder = new System.Text.StringBuilder();
        var first = true;
        foreach (var message in _session.Snapshot())
        {
            switch (message.Role)
            {
                case AiRole.User:
                    var shown = first && HasContext ? "Is this suspicious? " + _kind() : message.Text;
                    builder.Append("You:\r\n").Append(Lines(shown)).Append("\r\n\r\n");
                    first = false;
                    break;
                case AiRole.Assistant:
                    if (message.Text.Length > 0)
                        builder.Append(name).Append(":\r\n").Append(Lines(message.Text)).Append("\r\n\r\n");
                    break;
                case AiRole.Tool:
                    builder.Append("  [").Append(message.IsError ? "tool failed: " : "").Append(message.Shown.Length > 0 ? message.Shown : message.ToolName).Append("]\r\n\r\n");
                    break;
                case AiRole.Note:
                    builder.Append(message.IsError ? "Problem: " : "Note: ").Append(Lines(message.Text)).Append("\r\n\r\n");
                    break;
            }
        }

        if (_session.Status.Length > 0)
            builder.Append("… ").Append(_session.Status);
        _conversation.Text = builder.ToString();
        _conversation.SelectionStart = _conversation.TextLength;
        _conversation.ScrollToCaret();
    }

    private void Append(string who, string text) =>
        _conversation.AppendText(who + ":\r\n" + Lines(text) + "\r\n\r\n");

    private static string Lines(string text) => (text ?? "").Replace("\r\n", "\n").Replace("\n", "\r\n").TrimEnd();
}
