using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class AiAccountsForm : Form
{
    private readonly CheckBox[] _checks;
    private readonly TextBox[] _keys;
    private readonly ComboBox[] _models;
    private readonly Button[] _refresh;
    private readonly Label _status;
    private bool _loadingModels;

    public AiAccountsForm(bool embedded = false)
    {
        if (embedded)
        {
            TopLevel = false;
            FormBorderStyle = FormBorderStyle.None;
        }

        Theme.Style(this);
        Text = "AI accounts";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        ClientSize = new Size(680, 620);
        var intro = Theme.Body("Optional. Paste an API key for Grok, ChatGPT, or Claude. Keys are encrypted on this PC and are not required. Leave a box blank to keep a key that is already saved. Clear the checkbox to remove that key. The model list is loaded from each service. Automatic (newest) is the default and is saved as soon as you change it.");
        intro.Location = new Point(16, 12);
        intro.Size = new Size(640, 72);
        Controls.Add(intro);
        _checks = new CheckBox[AiProviderCatalog.All.Count];
        _keys = new TextBox[AiProviderCatalog.All.Count];
        _models = new ComboBox[AiProviderCatalog.All.Count];
        _refresh = new Button[AiProviderCatalog.All.Count];
        var settings = SetupIniStore.Load();
        for (var i = 0; i < AiProviderCatalog.All.Count; i++)
        {
            var provider = AiProviderCatalog.All[i];
            var top = 92 + i * 140;
            var check = new CheckBox
            {
                Text = AiProviderCatalog.DisplayName(provider) + (SecretStore.HasAiKey(provider) ? " (a key is saved)" : ""),
                Location = new Point(16, top),
                AutoSize = true,
                ForeColor = Theme.Text,
                Checked = SecretStore.HasAiKey(provider),
            };
            var box = new TextBox
            {
                Location = new Point(16, top + 28),
                Size = new Size(440, 28),
                UseSystemPasswordChar = true,
                PlaceholderText = "API key from " + AiProviderCatalog.KeyPage(provider),
            };
            var modelLabel = new Label
            {
                Text = "Model",
                Location = new Point(16, top + 64),
                AutoSize = true,
                ForeColor = Theme.Muted,
            };
            var combo = new ComboBox
            {
                Location = new Point(16, top + 86),
                Size = new Size(440, 28),
                DropDownStyle = ComboBoxStyle.DropDownList,
                Tag = provider,
            };
            SetItems(combo, Array.Empty<AiModelInfo>(), settings.AiModel(provider));
            var refresh = Theme.Secondary("Refresh");
            refresh.Location = new Point(468, top + 86);
            refresh.Width = 120;
            var captured = provider;
            var capturedCombo = combo;
            refresh.Click += async (_, _) => await RefreshModelsAsync(captured, capturedCombo, force: true);
            combo.SelectedIndexChanged += (_, _) => SaveModelChoice(captured, capturedCombo);
            _checks[i] = check;
            _keys[i] = box;
            _models[i] = combo;
            _refresh[i] = refresh;
            Controls.Add(check);
            Controls.Add(box);
            Controls.Add(modelLabel);
            Controls.Add(combo);
            Controls.Add(refresh);
        }

        _status = new Label { ForeColor = Theme.Warn, Location = new Point(16, 512), Size = new Size(640, 48) };
        Controls.Add(_status);
        if (!embedded)
        {
            var save = Theme.Primary("Save");
            save.Location = new Point(16, 568);
            save.Click += (_, _) =>
            {
                if (Apply())
                    DialogResult = DialogResult.OK;
            };
            Controls.Add(save);
        }

        Shown += async (_, _) =>
        {
            for (var i = 0; i < AiProviderCatalog.All.Count; i++)
            {
                if (SecretStore.HasAiKey(AiProviderCatalog.All[i]))
                    await RefreshModelsAsync(AiProviderCatalog.All[i], _models[i], force: false);
            }
        };
    }

    public bool Apply()
    {
        for (var i = 0; i < AiProviderCatalog.All.Count; i++)
        {
            var provider = AiProviderCatalog.All[i];
            var name = AiProviderCatalog.DisplayName(provider);
            var typed = _keys[i].Text.Trim();
            if (!_checks[i].Checked)
            {
                SecretStore.ClearAiKey(provider);
                continue;
            }

            if (typed.Length == 0)
            {
                if (!SecretStore.HasAiKey(provider))
                {
                    _status.Text = "Enter an API key for " + name + ", or clear the checkbox.";
                    return false;
                }

                continue;
            }

            SecretStore.SaveAiKey(provider, typed);
            _keys[i].Text = "";
        }

        _status.Text = "Saved. Keys stay in the encrypted store on this PC. Model choices are saved in settings.ini.";
        return true;
    }

    private async Task RefreshModelsAsync(AiProvider provider, ComboBox combo, bool force)
    {
        if (!SecretStore.HasAiKey(provider))
        {
            _status.Text = "Save an API key for " + AiProviderCatalog.DisplayName(provider) + " before loading its model list.";
            return;
        }

        var previous = SelectedModel(combo);
        try
        {
            _status.Text = "Loading " + AiProviderCatalog.DisplayName(provider) + " models...";
            var models = await AiAsker.ListModelsAsync(provider, force);
            SetItems(combo, models, previous);
            var picked = AiModelCatalog.IsAutomatic(previous)
                ? AiModelCatalog.PickAutomatic(provider, models)
                : previous;
            _status.Text = models.Count == 0
                ? AiProviderCatalog.DisplayName(provider) + " did not return any models."
                : AiProviderCatalog.DisplayName(provider) + " models loaded. Automatic currently picks " + (picked ?? "none") + ".";
        }
        catch (Exception ex)
        {
            _status.Text = SecretRedactor.Redact(ex.Message);
        }
    }

    private void SetItems(ComboBox combo, IReadOnlyList<AiModelInfo> models, string? selected)
    {
        _loadingModels = true;
        try
        {
            combo.Items.Clear();
            combo.Items.Add(new ModelChoice(AiModelCatalog.Automatic, "Automatic (newest)"));
            foreach (var model in models)
            {
                var label = string.IsNullOrWhiteSpace(model.DisplayName) || model.DisplayName == model.Id
                    ? model.Id
                    : model.DisplayName + " (" + model.Id + ")";
                combo.Items.Add(new ModelChoice(model.Id, label));
            }

            if (!AiModelCatalog.IsAutomatic(selected) && selected is not null
                && !models.Any(model => model.Id.Equals(selected, StringComparison.OrdinalIgnoreCase)))
                combo.Items.Add(new ModelChoice(selected, selected + " (saved)"));

            combo.SelectedIndex = IndexOf(combo, selected);
        }
        finally
        {
            _loadingModels = false;
        }
    }

    private void SaveModelChoice(AiProvider provider, ComboBox combo)
    {
        if (_loadingModels)
            return;
        SetupIniStore.SaveAiModel(provider, SelectedModel(combo));
    }

    private static int IndexOf(ComboBox combo, string? selected)
    {
        if (AiModelCatalog.IsAutomatic(selected))
            return 0;
        for (var i = 0; i < combo.Items.Count; i++)
        {
            if (combo.Items[i] is ModelChoice choice && choice.Id.Equals(selected, StringComparison.OrdinalIgnoreCase))
                return i;
        }

        return 0;
    }

    private static string SelectedModel(ComboBox combo) =>
        combo.SelectedItem is ModelChoice choice ? choice.Id : AiModelCatalog.Automatic;

    private sealed record ModelChoice(string Id, string Label)
    {
        public override string ToString() => Label;
    }
}
