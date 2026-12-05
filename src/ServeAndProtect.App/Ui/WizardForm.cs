using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class WizardForm : Form
{
    private readonly UserConfig _config;
    private readonly Panel _pages = new();
    private readonly TextBox _error = new();
    private readonly Button _copyError;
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
    private readonly CheckBox _cfaCheck = new();
    private readonly CheckBox _asrCheck = new();
    private readonly CheckedListBox _cfaPrograms = new();
    private readonly Label _tamper = new();

    public WizardForm(UserConfig config)
    {
        _config = config;
        Theme.Style(this);
        Text = ProductText.Name + " setup";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        ClientSize = new Size(760, 640);
        _pages.Location = new Point(0, 0);
        _pages.Size = new Size(760, 470);
        _error.ReadOnly = true;
        _error.Multiline = true;
        _error.ScrollBars = ScrollBars.Vertical;
        _error.WordWrap = true;
        _error.BorderStyle = BorderStyle.None;
        _error.BackColor = Theme.Background;
        _error.ForeColor = Theme.Danger;
        _error.TabStop = false;
        _error.Location = new Point(16, 478);
        _error.Size = new Size(500, 90);
        _copyError = Theme.Secondary("Copy error");
        _copyError.Location = new Point(528, 478);
        _copyError.Enabled = false;
        _copyError.Click += (_, _) =>
        {
            if (_error.Text.Length > 0)
                Clipboard.SetText(_error.Text);
        };
        var back = Theme.Secondary("Back");
        var next = Theme.Primary("Next");
        back.Location = new Point(520, 590);
        next.Location = new Point(640, 590);
        back.Click += (_, _) => ShowPage(_index - 1);
        next.Click += async (_, _) => await NextAsync(next);
        Controls.Add(_pages);
        Controls.Add(_error);
        Controls.Add(_copyError);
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
        _pages.Controls.Add(Page(5, DefenderPage()));
        _pages.Controls.Add(Page(6, FinishPage()));
    }

    private Control Welcome()
    {
        var panel = new Panel { Dock = DockStyle.Fill };
        var logo = Branding.LogoView(180);
        logo.Location = new Point(24, 8);
        var body = Theme.Body(ProductText.AddsToDefender + "\r\n\r\n" + ProductText.GamePauseScope + "\r\n\r\n" + ProductText.NotPerfect + "\r\n\r\n" + ProductText.DefenderMayRefuse);
        body.Location = new Point(24, logo.Bottom + 8);
        body.Size = new Size(680, 250);
        panel.Controls.Add(logo);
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
        var outlookHelp = Theme.Body(AlertMailDefaults.OutlookAppRegistrationHelp);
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

    private Control DefenderPage()
    {
        var panel = new Panel { Dock = DockStyle.Fill };
        var title = Theme.Heading("Defender's built-in blocking");
        title.Location = new Point(24, 16);
        _cfaCheck.Text = "Turn on Controlled Folder Access: Defender stops unknown programs from changing your documents before the write happens.";
        _cfaCheck.Checked = true;
        _cfaCheck.AutoSize = false;
        _cfaCheck.Location = new Point(24, 64);
        _cfaCheck.Size = new Size(700, 40);
        _asrCheck.Text = "Turn on the recommended attack surface reduction rules (password-theft, Office macro, script and USB tricks). You can change each rule later.";
        _asrCheck.Checked = true;
        _asrCheck.AutoSize = false;
        _asrCheck.Location = new Point(24, 108);
        _asrCheck.Size = new Size(700, 40);
        var allowLabel = Theme.Body("Programs to allow through Controlled Folder Access (games that save into Documents, mod managers):");
        allowLabel.Location = new Point(24, 154);
        allowLabel.Size = new Size(700, 24);
        _cfaPrograms.Location = new Point(24, 180);
        _cfaPrograms.Size = new Size(700, 110);
        _cfaPrograms.CheckOnClick = true;
        _cfaPrograms.BackColor = Theme.Card;
        _cfaPrograms.ForeColor = Theme.Text;
        _tamper.Location = new Point(24, 298);
        _tamper.Size = new Size(700, 100);
        _tamper.ForeColor = Theme.Muted;
        var open = Theme.Secondary("Open Windows Security (Tamper Protection)");
        open.Location = new Point(24, 404);
        open.Click += (_, _) =>
        {
            try
            {
                Process.Start(new ProcessStartInfo(DefenderGuard.TamperSettingsUri) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                SetError(OutlookSignInError.Format(ex));
                Log.Error(ex);
            }
        };
        panel.Controls.AddRange(new Control[] { title, _cfaCheck, _asrCheck, allowLabel, _cfaPrograms, _tamper, open });
        return panel;
    }

    private void RefreshDefenderPage()
    {
        var previous = _cfaPrograms.CheckedItems.Cast<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
        var installed = new List<string>();
        try
        {
            installed = InstalledProgramQuery.Load().Select(program => program.ExecutablePath).ToList();
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }

        _cfaPrograms.Items.Clear();
        foreach (var path in ControlledFolderAccess.SuggestAllowed(_picker.SelectedPaths, installed, Array.Empty<string>()))
            _cfaPrograms.Items.Add(path, previous.Count == 0 || previous.Contains(path));
        _tamper.Text = "Checking Tamper Protection…";
        _ = Task.Run(() =>
        {
            var tamper = SystemQueries.ReadTamperProtection();
            var text = tamper switch
            {
                true => "Tamper Protection is on. " + DefenderGuard.TamperExplanation,
                false => "Tamper Protection is off. No program can turn it on for you; use the button below. Until it is on, antivirus pauses while a checked program runs.",
                _ => "Tamper Protection state could not be read.",
            };
            if (!IsDisposed)
                BeginInvoke(() => _tamper.Text = text);
        });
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
        if (index < 0 || index > 6)
            return;
        _index = index;
        foreach (Control page in _pages.Controls)
            page.Visible = page.Tag is int number && number == index;
        SetError("");
        if (index == 3)
            _aiAccounts.Show();
        if (index == 4)
            _picker.Show();
        if (index == 5)
            RefreshDefenderPage();
    }

    private async Task NextAsync(Button next)
    {
        SetError("");
        try
        {
            if (_index == 1 && !AlertMailValidator.IsValidEmail(_email.Text))
            {
                SetError("Enter the email address that should receive alerts.");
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
                        SetError("Enter a Gmail app password. It stays on this PC.");
                        return;
                    }

                    SecretStore.SaveGmailAppPassword(_gmailPassword.Text.Trim());
                    _gmailPassword.Text = "";
                }
                else if (!_outlookSignedIn)
                {
                    SetError("Sign in to Outlook with the device code or the browser. An app password will not work.");
                    return;
                }
            }

            if (_index == 6)
            {
                next.Enabled = false;
                _config.AlertEmail = _email.Text.Trim();
                _config.Provider = _provider;
                _config.OutlookSmtp = _outlookSmtp;
                _config.OutlookClientId = _provider == MailProvider.Outlook ? _clientId.Text.Trim() : null;
                _config.CheckedExecutables = _picker.SelectedPaths.ToList();
                _config.ControlledFolderAccessWanted = _cfaCheck.Checked;
                _config.RecommendedAsrWanted = _asrCheck.Checked;
                _config.ControlledFolderAllowedByUser = _cfaPrograms.CheckedItems.Cast<string>().ToList();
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
            SetError(OutlookSignInError.Format(ex));
            Log.Error(ex);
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

    private void SetError(string text, Exception? exception = null)
    {
        _error.Text = text;
        _copyError.Enabled = text.Length > 0;
        if (exception is not null)
            Log.Error(OutlookSignInError.ForLog(exception));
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
            SetError("");
            _deviceCode.Text = "Outlook sign-in succeeded. The refresh token is encrypted on this PC.";
        }
        catch (Exception ex)
        {
            SetError(OutlookSignInError.Format(ex), ex);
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
            SetError("");
            _deviceCode.Text = "Outlook sign-in succeeded.";
        }
        catch (Exception ex)
        {
            SetError(OutlookSignInError.Format(ex), ex);
        }
    }
}
