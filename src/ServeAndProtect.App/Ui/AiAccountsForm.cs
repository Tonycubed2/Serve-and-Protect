using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class AiAccountsForm : Form
{
    private readonly CheckBox[] _checks;
    private readonly TextBox[] _keys;
    private readonly Label _status = new() { ForeColor = Theme.Warn, Location = new Point(16, 300), Size = new Size(600, 60) };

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
        ClientSize = new Size(640, 420);
        var intro = Theme.Body("Optional. Paste an API key for Grok, ChatGPT, or Claude. Keys are encrypted on this PC and are not required. Leave a box blank to keep a key that is already saved. Clear the checkbox to remove that key.");
        intro.Location = new Point(16, 12);
        intro.Size = new Size(600, 64);
        Controls.Add(intro);
        _checks = new CheckBox[AiProviderCatalog.All.Count];
        _keys = new TextBox[AiProviderCatalog.All.Count];
        for (var i = 0; i < AiProviderCatalog.All.Count; i++)
        {
            var provider = AiProviderCatalog.All[i];
            var top = 88 + i * 64;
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
                Size = new Size(420, 28),
                UseSystemPasswordChar = true,
                PlaceholderText = "API key from " + AiProviderCatalog.KeyPage(provider),
            };
            _checks[i] = check;
            _keys[i] = box;
            Controls.Add(check);
            Controls.Add(box);
        }

        Controls.Add(_status);
        if (!embedded)
        {
            var save = Theme.Primary("Save");
            save.Location = new Point(16, 370);
            save.Click += (_, _) =>
            {
                if (Apply())
                    DialogResult = DialogResult.OK;
            };
            Controls.Add(save);
        }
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

        _status.Text = "Saved. Keys stay in the encrypted store on this PC. They are not written to config.json.";
        return true;
    }
}
