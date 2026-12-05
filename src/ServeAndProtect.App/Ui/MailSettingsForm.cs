using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class MailSettingsForm : Form
{
    private readonly UserConfig _config;
    private readonly TextBox _email = new();
    private readonly TextBox _clientId = new();
    private readonly TextBox _gmailPassword = new();
    private readonly RadioButton _gmail = new();
    private readonly RadioButton _outlook = new();
    private readonly RadioButton _personal = new();
    private readonly RadioButton _business = new();
    private readonly Label _status = new();

    public MailSettingsForm(UserConfig config)
    {
        _config = config;
        Theme.Style(this);
        Text = "Alert mail";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        ClientSize = new Size(640, 460);
        var body = Theme.Body("Gmail stays on smtp.gmail.com port 587. Outlook uses Microsoft sign-in, not an app password. Pick the SMTP server that matches the mailbox.");
        body.Location = new Point(16, 16);
        body.Size = new Size(600, 48);
        _gmail.Text = "Gmail (" + AlertMailDefaults.GmailHost + ")";
        _gmail.Location = new Point(16, 72);
        _gmail.AutoSize = true;
        _gmail.ForeColor = Theme.Text;
        _outlook.Text = "Outlook";
        _outlook.Location = new Point(16, 100);
        _outlook.AutoSize = true;
        _outlook.ForeColor = Theme.Text;
        _personal.Text = "Personal Outlook.com, Hotmail, or Live (" + AlertMailDefaults.OutlookPersonalHost + ")";
        _personal.Location = new Point(36, 128);
        _personal.AutoSize = true;
        _personal.ForeColor = Theme.Text;
        _business.Text = "Business Microsoft 365 (" + AlertMailDefaults.OutlookMicrosoft365Host + ")";
        _business.Location = new Point(36, 156);
        _business.AutoSize = true;
        _business.ForeColor = Theme.Text;
        _email.Location = new Point(16, 196);
        _email.Size = new Size(420, 28);
        _email.Text = config.AlertEmail;
        _clientId.Location = new Point(16, 236);
        _clientId.Size = new Size(420, 28);
        _clientId.PlaceholderText = "Entra application (client) id";
        _clientId.Text = config.OutlookClientId ?? "";
        _gmailPassword.Location = new Point(16, 276);
        _gmailPassword.Size = new Size(420, 28);
        _gmailPassword.UseSystemPasswordChar = true;
        _gmailPassword.PlaceholderText = "New Gmail app password, leave blank to keep the saved one";
        _status.Location = new Point(16, 316);
        _status.Size = new Size(600, 70);
        _status.ForeColor = Theme.Warn;
        var save = Theme.Primary("Save");
        var signIn = Theme.Secondary("Sign in to Outlook again");
        save.Location = new Point(16, 400);
        signIn.Location = new Point(120, 400);
        save.Click += (_, _) =>
        {
            if (SaveSettings())
                DialogResult = DialogResult.OK;
        };
        signIn.Click += async (_, _) => await SignInAsync();
        _gmail.CheckedChanged += (_, _) => UpdateEnabled();
        _outlook.CheckedChanged += (_, _) => UpdateEnabled();
        if (config.Provider == MailProvider.Outlook)
            _outlook.Checked = true;
        else
            _gmail.Checked = true;
        if (config.OutlookSmtp == OutlookSmtp.Microsoft365)
            _business.Checked = true;
        else
            _personal.Checked = true;
        Controls.AddRange(new Control[] { body, _gmail, _outlook, _personal, _business, _email, _clientId, _gmailPassword, _status, save, signIn });
        UpdateEnabled();
    }

    private void UpdateEnabled()
    {
        var outlook = _outlook.Checked;
        _personal.Enabled = outlook;
        _business.Enabled = outlook;
        _clientId.Enabled = outlook;
        _gmailPassword.Enabled = !outlook;
    }

    private bool SaveSettings()
    {
        if (!AlertMailValidator.IsValidEmail(_email.Text))
        {
            _status.Text = "Enter a valid alert email address.";
            return false;
        }

        _config.AlertEmail = _email.Text.Trim();
        _config.Provider = _outlook.Checked ? MailProvider.Outlook : MailProvider.Gmail;
        _config.OutlookSmtp = _business.Checked ? OutlookSmtp.Microsoft365 : OutlookSmtp.Personal;
        if (_config.Provider == MailProvider.Outlook)
        {
            if (!AlertMailValidator.IsGuidClientId(_clientId.Text))
            {
                _status.Text = "Outlook needs the Entra application (client) id. An app password will not work.";
                return false;
            }

            _config.OutlookClientId = _clientId.Text.Trim();
        }

        if (_config.Provider == MailProvider.Gmail && _gmailPassword.Text.Length > 0)
        {
            SecretStore.SaveGmailAppPassword(_gmailPassword.Text);
            _gmailPassword.Text = "";
        }

        _config.Save();
        _status.Text = "Saved. Alerts use " + AlertMailDefaults.Host(_config.Provider, _config.OutlookSmtp) + " port " + AlertMailDefaults.Port(_config.Provider) + ".";
        return true;
    }

    private async Task SignInAsync()
    {
        try
        {
            if (!SaveSettings())
                return;
            if (_config.Provider != MailProvider.Outlook)
                return;
            await OutlookAuth.SignInInteractiveAsync(_config, Handle, CancellationToken.None);
            _status.Text = "Outlook sign-in succeeded. The refresh token stays on this PC.";
        }
        catch (Exception ex)
        {
            _status.Text = ex.Message;
        }
    }
}
