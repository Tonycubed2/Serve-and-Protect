using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class WizardForm : Form
{
    private readonly UserConfig _config;
    private readonly Panel _pages = new();
    private readonly Label _error = new();
    private int _index;
    private MailProvider _provider = MailProvider.Gmail;
    private OutlookSmtp _outlookSmtp = OutlookSmtp.Personal;
    private readonly RadioButton _personalServer = new();
    private readonly RadioButton _businessServer = new();
    private readonly AiAccountsForm _aiAccounts = new(embedded: true);
    private readonly TextBox _email = new();
    private readonly TextBox _gmailPassword = new();
    private readonly TextBox _clientId = new();
    private readonly Label _deviceCode = new();
    private readonly ProgramPickerForm _picker;
    private bool _outlookSignedIn;

    public WizardForm(UserConfig config)
    {
        _config = config;
        Theme.Style(this);
        Text = ProductText.Name + " setup";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        ClientSize = new Size(760, 560);
        _pages.Location = new Point(0, 0);
        _pages.Size = new Size(760, 470);
        _error.ForeColor = Theme.Danger;
        _error.Location = new Point(16, 476);
        _error.Size = new Size(480, 40);
        var back = Theme.Secondary("Back");
        var next = Theme.Primary("Next");
        back.Location = new Point(520, 510);
        next.Location = new Point(640, 510);
        back.Click += (_, _) => ShowPage(_index - 1);
        next.Click += async (_, _) => await NextAsync(next);
        Controls.Add(_pages);
        Controls.Add(_error);
        Controls.Add(back);
        Controls.Add(next);
        _picker = new ProgramPickerForm(config.CheckedExecutables, embedded: true);
        BuildPages();
        ShowPage(0);
    }

    private void BuildPages()
    {
        _pages.Controls.Add(Page(0, Welcome()));
        _pages.Controls.Add(Page(1, EmailPage()));
        _pages.Controls.Add(Page(2, CredentialPage()));
        var programs = new Panel { Dock = DockStyle.Fill };
        var label = Theme.Body("These are the programs Windows reports. Check the ones that should pause Defender real-time protection while they are running. Leave mod tools unchecked.");
        label.Dock = DockStyle.Top;
        label.Height = 48;
        _picker.Dock = DockStyle.Fill;
        programs.Controls.Add(_picker);
        programs.Controls.Add(label);
        _pages.Controls.Add(Page(3, AiPage()));
        _pages.Controls.Add(Page(4, programs));
        _pages.Controls.Add(Page(5, FinishPage()));
    }

    private Control Welcome()
    {
        var panel = new Panel { Dock = DockStyle.Fill };
        var title = Theme.Heading(ProductText.Name);
        title.Location = new Point(24, 24);
        var body = Theme.Body(ProductText.AddsToDefender + "\r\n\r\n" + ProductText.GamePauseScope + "\r\n\r\n" + ProductText.NotPerfect + "\r\n\r\n" + ProductText.DefenderMayRefuse);
        body.Location = new Point(24, 80);
        body.Size = new Size(680, 320);
        panel.Controls.Add(title);
        panel.Controls.Add(body);
        return panel;
    }

    private Control EmailPage()
    {
        var panel = new Panel { Dock = DockStyle.Fill };
        var title = Theme.Heading("Alert email");
        title.Location = new Point(24, 24);
        var body = Theme.Body("Alerts go to an address you choose. Gmail uses smtp.gmail.com port 587 and an app password stored only on this PC. Outlook uses Microsoft sign-in. Pick the Outlook server that matches the mailbox. An Outlook app password will not work.");
        body.Location = new Point(24, 72);
        body.Size = new Size(680, 72);
        var gmail = new RadioButton { Text = "Gmail", Location = new Point(24, 150), AutoSize = true, Checked = true, ForeColor = Theme.Text };
        var outlook = new RadioButton { Text = "Outlook", Location = new Point(140, 150), AutoSize = true, ForeColor = Theme.Text };
        _personalServer.Text = "Personal Outlook.com, Hotmail, or Live (" + AlertMailDefaults.OutlookPersonalHost + ")";
        _personalServer.Location = new Point(40, 182);
        _personalServer.AutoSize = true;
        _personalServer.ForeColor = Theme.Text;
        _personalServer.Checked = true;
        _businessServer.Text = "Business Microsoft 365, your own domain (" + AlertMailDefaults.OutlookMicrosoft365Host + ")";
        _businessServer.Location = new Point(40, 210);
        _businessServer.AutoSize = true;
        _businessServer.ForeColor = Theme.Text;
        gmail.CheckedChanged += (_, _) => { if (gmail.Checked) _provider = MailProvider.Gmail; SetOutlookServerEnabled(); };
        outlook.CheckedChanged += (_, _) => { if (outlook.Checked) _provider = MailProvider.Outlook; SetOutlookServerEnabled(); };
        _personalServer.CheckedChanged += (_, _) => { if (_personalServer.Checked) _outlookSmtp = OutlookSmtp.Personal; };
        _businessServer.CheckedChanged += (_, _) => { if (_businessServer.Checked) _outlookSmtp = OutlookSmtp.Microsoft365; };
        _email.Location = new Point(24, 250);
        _email.Size = new Size(420, 28);
        _email.PlaceholderText = "you@example.com";
        SetOutlookServerEnabled();
        panel.Controls.Add(title);
        panel.Controls.Add(body);
        panel.Controls.Add(gmail);
        panel.Controls.Add(outlook);
        panel.Controls.Add(_personalServer);
        panel.Controls.Add(_businessServer);
        panel.Controls.Add(_email);
        return panel;
    }

    private Control CredentialPage()
    {
        var panel = new Panel { Dock = DockStyle.Fill };
        var title = Theme.Heading("Sign in for alerts");
        title.Location = new Point(24, 24);
        _gmailPassword.UseSystemPasswordChar = true;
        _gmailPassword.Location = new Point(24, 120);
        _gmailPassword.Size = new Size(420, 28);
        _gmailPassword.PlaceholderText = "Gmail app password";
        var gmailHelp = Theme.Body("Create an app password in the Google account security page. Do not type your normal Gmail password. It is encrypted for your Windows user and is not written to the Serve and Protect folder as plain text.");
        gmailHelp.Location = new Point(24, 160);
        gmailHelp.Size = new Size(680, 80);
        _clientId.Location = new Point(24, 280);
        _clientId.Size = new Size(420, 28);
        _clientId.PlaceholderText = "Azure application (client) id";
        var outlookHelp = Theme.Body("Entra app: supported account types must include work accounts for a business mailbox (or both work and personal). Add delegated SMTP.Send, turn on public client flows, and paste the application id. No client secret. Microsoft 365 will not send if Authenticated SMTP is off for the mailbox. Sign-in uses https://login.microsoftonline.com/common.");
        outlookHelp.Location = new Point(24, 312);
        outlookHelp.Size = new Size(680, 84);
        var device = Theme.Secondary("Sign in with a device code");
        var browser = Theme.Secondary("Sign in in the browser");
        device.Location = new Point(24, 400);
        browser.Location = new Point(260, 400);
        _deviceCode.Location = new Point(24, 440);
        _deviceCode.Size = new Size(680, 40);
        _deviceCode.ForeColor = Theme.Warn;
        device.Click += async (_, _) => await DeviceCodeAsync();
        browser.Click += async (_, _) => await BrowserSignInAsync();
        panel.Controls.Add(title);
        panel.Controls.Add(_gmailPassword);
        panel.Controls.Add(gmailHelp);
        panel.Controls.Add(_clientId);
        panel.Controls.Add(outlookHelp);
        panel.Controls.Add(device);
        panel.Controls.Add(browser);
        panel.Controls.Add(_deviceCode);
        panel.Tag = "credentials";
        return panel;
    }

    private Control FinishPage()
    {
        var panel = new Panel { Dock = DockStyle.Fill };
        var title = Theme.Heading("Starts at sign-in");
        title.Location = new Point(24, 24);
        var body = Theme.Body(
            "Finish registers three scheduled tasks:\r\n"
            + "• Serve and Protect, at sign-in, so the guard is running.\r\n"
            + "• A boot task and a five-minute watchdog that turn Defender real-time protection back on if this program is not running.\r\n"
            + "Uninstall removes those tasks. Closing the window does not.\r\n\r\n"
            + "Load the unpacked browser extension from the extension folder (Edge or Chrome, developer mode) so password forms are checked before they are submitted.\r\n\r\n"
            + ProductText.NotPerfect);
        body.Location = new Point(24, 80);
        body.Size = new Size(680, 280);
        var open = Theme.Secondary("Open extension folder");
        open.Location = new Point(24, 380);
        open.Click += (_, _) =>
        {
            if (Directory.Exists(AppPaths.ExtensionDirectory))
                Process.Start(new ProcessStartInfo("explorer.exe", AppPaths.ExtensionDirectory) { UseShellExecute = true });
        };
        panel.Controls.Add(title);
        panel.Controls.Add(body);
        panel.Controls.Add(open);
        return panel;
    }

    private Control AiPage()
    {
        var panel = new Panel { Dock = DockStyle.Fill };
        _aiAccounts.Dock = DockStyle.Fill;
        panel.Controls.Add(_aiAccounts);
        return panel;
    }

    private static Panel Page(int index, Control child)
    {
        var panel = new Panel { Dock = DockStyle.Fill, Visible = index == 0, Tag = index };
        child.Dock = DockStyle.Fill;
        panel.Controls.Add(child);
        return panel;
    }

    private void ShowPage(int index)
    {
        if (index < 0 || index > 5)
            return;
        _index = index;
        foreach (Control page in _pages.Controls)
            page.Visible = page.Tag is int number && number == index;
        _error.Text = "";
        if (index == 3)
            _aiAccounts.Show();
        if (index == 4)
            _picker.Show();
    }

    private async Task NextAsync(Button next)
    {
        _error.Text = "";
        try
        {
            if (_index == 1 && !AlertMailValidator.IsValidEmail(_email.Text))
            {
                _error.Text = "Enter the email address that should receive alerts.";
                return;
            }

            if (_index == 3 && !_aiAccounts.Apply())
                return;

            if (_index == 2)
            {
                if (_provider == MailProvider.Gmail)
                {
                    if (_gmailPassword.Text.Trim().Length == 0)
                    {
                        _error.Text = "Enter a Gmail app password. It stays on this PC.";
                        return;
                    }

                    SecretStore.SaveGmailAppPassword(_gmailPassword.Text.Trim());
                    _gmailPassword.Text = "";
                }
                else if (!_outlookSignedIn)
                {
                    _error.Text = "Sign in to Outlook with the device code or the browser. An app password will not work.";
                    return;
                }
            }

            if (_index == 5)
            {
                next.Enabled = false;
                _config.AlertEmail = _email.Text.Trim();
                _config.Provider = _provider;
                _config.OutlookSmtp = _outlookSmtp;
                _config.OutlookClientId = _provider == MailProvider.Outlook ? _clientId.Text.Trim() : null;
                _config.CheckedExecutables = _picker.SelectedPaths.ToList();
                _config.FirstRunComplete = true;
                _config.Save();
                StartupRegistration.Install(Environment.ProcessPath ?? Application.ExecutablePath);
                DialogResult = DialogResult.OK;
                Close();
                return;
            }

            ShowPage(_index + 1);
        }
        catch (Exception ex)
        {
            _error.Text = ex.Message;
            next.Enabled = true;
        }

        await Task.CompletedTask;
    }

    private void SetOutlookServerEnabled()
    {
        var outlook = _provider == MailProvider.Outlook;
        _personalServer.Enabled = outlook;
        _businessServer.Enabled = outlook;
    }

    private async Task DeviceCodeAsync()
    {
        try
        {
            _config.AlertEmail = _email.Text.Trim();
            _config.Provider = MailProvider.Outlook;
            _config.OutlookClientId = _clientId.Text.Trim();
            await OutlookAuth.GetAccessTokenAsync(_config, message => _deviceCode.Text = message, CancellationToken.None);
            _outlookSignedIn = true;
            _error.Text = "";
            _deviceCode.Text = "Outlook sign-in succeeded. The refresh token is encrypted on this PC.";
        }
        catch (Exception ex)
        {
            _error.Text = ex.Message;
        }
    }

    private async Task BrowserSignInAsync()
    {
        try
        {
            _config.AlertEmail = _email.Text.Trim();
            _config.Provider = MailProvider.Outlook;
            _config.OutlookClientId = _clientId.Text.Trim();
            await OutlookAuth.SignInInteractiveAsync(_config, Handle, CancellationToken.None);
            _outlookSignedIn = true;
            _deviceCode.Text = "Outlook sign-in succeeded.";
        }
        catch (Exception ex)
        {
            _error.Text = ex.Message;
        }
    }
}
