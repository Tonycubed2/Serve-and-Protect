using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// AI accounts, ReSaver style: pick an engine preset (Grok, ChatGPT, Claude, Gemini, OpenRouter, Ollama, LM Studio
/// or any OpenAI-compatible server), edit its base URL, paste a key (engines on this PC need none) and pick a real
/// model with List models, which asks the engine itself. Keys are encrypted on this PC. Nothing opens a browser.
/// </summary>
internal sealed class AiAccountsForm : Form
{
    private sealed class Draft
    {
        public string BaseUrl = "";
        public string Model = "";
        public string TypedKey = "";
        public bool ClearKey;
        public bool Use;
    }

    private readonly ListBox _engines = new();
    private readonly Label _title;
    private readonly Label _note;
    private readonly TextBox _baseUrl = new();
    private readonly TextBox _key = new();
    private readonly ComboBox _model = new();
    private readonly CheckBox _use = new();
    private readonly Label _status;
    private readonly Dictionary<AiProvider, Draft> _drafts = new();
    private readonly List<string> _order;
    private AiProvider? _shown;

    public AiAccountsForm(bool embedded = false)
    {
        if (embedded)
        {
            TopLevel = false;
            FormBorderStyle = FormBorderStyle.None;
        }

        Theme.Style(this);
        Text = "AI accounts";
        if (!embedded)
        {
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
        }

        ClientSize = new Size(700, 600);
        var ini = SetupIniStore.Load();
        _order = ini.AiProvidersChecked.ToList();
        foreach (var provider in AiProviderCatalog.All)
        {
            _drafts[provider] = new Draft
            {
                BaseUrl = ini.AiBaseUrl(provider),
                Model = ini.AiModel(provider),
                Use = AiClient.IsReady(provider, ini) || _order.Contains(provider.ToString(), StringComparer.OrdinalIgnoreCase),
            };
        }

        var intro = Theme.Body("Optional. Answers stay inside Serve and Protect. Pick an engine, paste its API key (engines on this PC need none), then use List models to pick a model the engine really has. The first engine in use is the default for Ask AI and AI auto-vet.");
        intro.Location = new Point(16, 12);
        intro.Size = new Size(668, 56);
        intro.MaximumSize = new Size(668, 0);

        _engines.Location = new Point(16, 76);
        _engines.Size = new Size(210, 420);
        _engines.BackColor = Theme.Card;
        _engines.ForeColor = Theme.Text;
        _engines.SelectedIndexChanged += (_, _) => ShowEngine();

        var x = 240;
        _title = new Label { Location = new Point(x, 76), Size = new Size(440, 26), ForeColor = Theme.Text, Font = new Font(Font.FontFamily, 11f, FontStyle.Bold) };
        _note = new Label { Location = new Point(x, 104), Size = new Size(440, 54), ForeColor = Theme.Muted };
        Controls.Add(Caption("Base URL", x, 162));
        _baseUrl.Location = new Point(x, 182);
        _baseUrl.Size = new Size(440, 28);
        Controls.Add(Caption("API key", x, 218));
        _key.Location = new Point(x, 238);
        _key.Size = new Size(340, 28);
        _key.UseSystemPasswordChar = true;
        var clear = Theme.Secondary("Remove key");
        clear.Location = new Point(x + 348, 236);
        clear.Width = 92;
        clear.Click += (_, _) => RemoveKey();
        Controls.Add(Caption("Model", x, 274));
        _model.Location = new Point(x, 294);
        _model.Size = new Size(300, 28);
        _model.DropDownStyle = ComboBoxStyle.DropDown;
        var list = Theme.Secondary("List models");
        list.Location = new Point(x + 308, 292);
        list.Width = 132;
        list.Click += async (_, _) => await ListModelsAsync();
        _use.Location = new Point(x, 336);
        _use.AutoSize = true;
        _use.ForeColor = Theme.Text;
        _use.Text = "Use this engine";
        var makeDefault = Theme.Secondary("Make default");
        makeDefault.Location = new Point(x, 370);
        makeDefault.Click += (_, _) => MakeDefault();
        var test = Theme.Secondary("Test");
        test.Location = new Point(x + 150, 370);
        test.Click += async (_, _) => await TestAsync();

        _status = new Label { ForeColor = Theme.Warn, Location = new Point(240, 420), Size = new Size(440, 76) };
        Controls.Add(intro);
        Controls.Add(_engines);
        Controls.Add(_title);
        Controls.Add(_note);
        Controls.Add(_baseUrl);
        Controls.Add(_key);
        Controls.Add(clear);
        Controls.Add(_model);
        Controls.Add(list);
        Controls.Add(_use);
        Controls.Add(makeDefault);
        Controls.Add(test);
        Controls.Add(_status);
        if (!embedded)
        {
            var save = Theme.Primary("Save");
            save.Location = new Point(16, 548);
            save.Click += (_, _) =>
            {
                if (Apply())
                    DialogResult = DialogResult.OK;
            };
            Controls.Add(save);
        }

        FillList();
        _engines.SelectedIndex = 0;
    }

    private Label Caption(string text, int x, int y) => new() { Text = text, Location = new Point(x, y), AutoSize = true, ForeColor = Theme.Muted };

    private sealed record EngineItem(AiProvider Provider, string Label)
    {
        public override string ToString() => Label;
    }

    private void FillList()
    {
        var selected = _engines.SelectedIndex;
        _engines.Items.Clear();
        var first = DefaultProvider();
        foreach (var provider in AiProviderCatalog.All)
        {
            var draft = _drafts[provider];
            var saved = SecretStore.HasAiKey(provider) && !draft.ClearKey || draft.TypedKey.Length > 0;
            var label = AiProviderCatalog.DisplayName(provider)
                + (provider == first ? "  ★" : "")
                + (draft.Use ? "  (in use)" : saved ? "  (key saved)" : "");
            _engines.Items.Add(new EngineItem(provider, label));
        }

        if (selected >= 0 && selected < _engines.Items.Count)
            _engines.SelectedIndex = selected;
    }

    private AiProvider? DefaultProvider()
    {
        foreach (var name in _order)
        {
            if (Enum.TryParse<AiProvider>(name, true, out var provider) && _drafts.TryGetValue(provider, out var draft) && draft.Use)
                return provider;
        }

        return AiProviderCatalog.All.Cast<AiProvider?>().FirstOrDefault(provider => _drafts[provider!.Value].Use);
    }

    private void CaptureFields()
    {
        if (_shown is not AiProvider provider)
            return;
        var draft = _drafts[provider];
        draft.BaseUrl = _baseUrl.Text.Trim();
        draft.Model = (_model.Text ?? "").Trim();
        if (draft.Model.StartsWith("Automatic", StringComparison.OrdinalIgnoreCase))
            draft.Model = AiModelCatalog.Automatic;
        if (_key.Text.Trim().Length > 0)
        {
            draft.TypedKey = _key.Text.Trim();
            draft.ClearKey = false;
            draft.Use = true;
        }

        draft.Use = _use.Checked || (draft.TypedKey.Length > 0 && _key.Text.Trim().Length > 0);
    }

    private void ShowEngine()
    {
        CaptureFields();
        if (_engines.SelectedItem is not EngineItem item)
            return;
        _shown = null;
        var provider = item.Provider;
        var preset = AiPresets.For(provider);
        var draft = _drafts[provider];
        _title.Text = preset.Name;
        _note.Text = preset.Note + (preset.KeyPage.Length > 0 ? " Get a key at " + preset.KeyPage + "." : "");
        _baseUrl.Text = draft.BaseUrl;
        _key.Text = "";
        var hasKey = draft.TypedKey.Length > 0 || (SecretStore.HasAiKey(provider) && !draft.ClearKey);
        _key.PlaceholderText = hasKey ? "A key is saved. Paste a new one to replace it." : preset.NeedsKey ? "Paste the API key" : "No key needed (optional)";
        _model.Items.Clear();
        _model.Items.Add("Automatic (pick from the engine's list)");
        if (!AiModelCatalog.IsAutomatic(draft.Model))
            _model.Items.Add(draft.Model);
        _model.Text = AiModelCatalog.IsAutomatic(draft.Model) ? (_model.Items[0] as string ?? "") : draft.Model;
        _use.Checked = draft.Use;
        _shown = provider;
    }

    private void RemoveKey()
    {
        if (_shown is not AiProvider provider)
            return;
        var draft = _drafts[provider];
        draft.ClearKey = true;
        draft.TypedKey = "";
        _key.Text = "";
        if (AiPresets.For(provider).NeedsKey)
        {
            draft.Use = false;
            _use.Checked = false;
        }

        _status.Text = "The key is removed when you save.";
        FillList();
    }

    private void MakeDefault()
    {
        CaptureFields();
        if (_shown is not AiProvider provider)
            return;
        _drafts[provider].Use = true;
        _use.Checked = true;
        _order.RemoveAll(name => name.Equals(provider.ToString(), StringComparison.OrdinalIgnoreCase));
        _order.Insert(0, provider.ToString());
        _status.Text = AiProviderCatalog.DisplayName(provider) + " is the default once you save.";
        FillList();
    }

    private string? KeyFor(AiProvider provider)
    {
        var draft = _drafts[provider];
        if (draft.TypedKey.Length > 0)
            return draft.TypedKey;
        return draft.ClearKey ? null : SecretStore.LoadAiKey(provider);
    }

    private async Task ListModelsAsync()
    {
        CaptureFields();
        if (_shown is not AiProvider provider)
            return;
        var draft = _drafts[provider];
        var preset = AiPresets.For(provider);
        var key = KeyFor(provider);
        if (preset.NeedsKey && string.IsNullOrEmpty(key))
        {
            _status.Text = "Paste the API key first.";
            return;
        }

        if (draft.BaseUrl.Length == 0)
        {
            _status.Text = "Enter the base URL first.";
            return;
        }

        _status.Text = "Asking " + preset.Name + " for its models…";
        try
        {
            var models = await AiClient.ListModelsAsync(provider, draft.BaseUrl, key, force: true, CancellationToken.None);
            if (_shown != provider)
                return;
            var keep = _model.Text;
            _model.Items.Clear();
            _model.Items.Add("Automatic (pick from the engine's list)");
            foreach (var model in models)
                _model.Items.Add(model.Id);
            _model.Text = keep;
            _model.DroppedDown = true;
            var automatic = AiModelCatalog.PickAutomatic(provider, models);
            _status.Text = models.Count + " models listed. Automatic would pick " + (automatic ?? "none") + ".";
        }
        catch (Exception ex)
        {
            _status.Text = SecretRedactor.Redact(ex.Message);
        }
    }

    private async Task TestAsync()
    {
        CaptureFields();
        if (_shown is not AiProvider provider)
            return;
        var draft = _drafts[provider];
        var preset = AiPresets.For(provider);
        var key = KeyFor(provider);
        try
        {
            var model = draft.Model;
            if (AiModelCatalog.IsAutomatic(model))
            {
                var models = await AiClient.ListModelsAsync(provider, draft.BaseUrl, key, force: false, CancellationToken.None);
                model = AiModelCatalog.PickAutomatic(provider, models) ?? "";
            }

            if (model.Length == 0)
            {
                _status.Text = "Pick a model first (List models).";
                return;
            }

            _status.Text = "Testing " + preset.Name + " (" + model + ")…";
            var session = AiClient.NewSession(new AiEngineSettings(provider, preset.Api, draft.BaseUrl, model, key, WebSearch: false, MaxTokens: 50));
            var error = await Task.Run(() => session.SendAsync("Reply with the single word OK.", "You are a connection test.", CancellationToken.None));
            var answer = session.Snapshot().LastOrDefault(message => message.Role == AiRole.Assistant)?.Text ?? "";
            _status.Text = error ?? preset.Name + " answered: " + (answer.Length > 80 ? answer[..80] : answer);
        }
        catch (Exception ex)
        {
            _status.Text = SecretRedactor.Redact(ex.Message);
        }
    }

    public bool Apply()
    {
        CaptureFields();
        var ini = SetupIniStore.Load();
        foreach (var provider in AiProviderCatalog.All)
        {
            var draft = _drafts[provider];
            var preset = AiPresets.For(provider);
            if (draft.Use && preset.NeedsKey && KeyFor(provider) is null or "")
            {
                _status.Text = "Paste an API key for " + preset.Name + ", or clear Use this engine.";
                _engines.SelectedIndex = AiProviderCatalog.All.ToList().IndexOf(provider);
                return false;
            }

            if (draft.Use && draft.BaseUrl.Length == 0)
            {
                _status.Text = "Enter the base URL for " + preset.Name + ".";
                return false;
            }
        }

        foreach (var provider in AiProviderCatalog.All)
        {
            var draft = _drafts[provider];
            if (draft.TypedKey.Length > 0)
                SecretStore.SaveAiKey(provider, draft.TypedKey);
            else if (draft.ClearKey)
                SecretStore.ClearAiKey(provider);
            draft.TypedKey = "";
            draft.ClearKey = false;
            ini.SetAiBaseUrl(provider, draft.BaseUrl);
            ini.SetAiModel(provider, AiModelCatalog.IsAutomatic(draft.Model) ? AiModelCatalog.Automatic : draft.Model);
        }

        var inUse = _order
            .Select(name => Enum.TryParse<AiProvider>(name, true, out var provider) ? provider : (AiProvider?)null)
            .Where(provider => provider is not null && _drafts[provider.Value].Use)
            .Select(provider => provider!.Value)
            .Concat(AiProviderCatalog.All.Where(provider => _drafts[provider].Use))
            .Distinct()
            .Select(provider => provider.ToString())
            .ToList();
        ini.AiProvidersChecked = inUse;
        SetupIniStore.Save(ini);
        _key.Text = "";
        FillList();
        _status.Text = "Saved. Keys stay encrypted on this PC; engine, address and model choices are in settings.ini.";
        return true;
    }
}
