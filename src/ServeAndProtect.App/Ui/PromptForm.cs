using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>The words on the finding question's buttons.</summary>
internal static class PromptLabels
{
    public const string AllowOnce = "Allow this one time";
    public const string TrustDefault = "Always allow (remember)";
    public const string Hint = "Block stops it. Allow this one time lets it through now and is NOT remembered: the next time it changes something you are asked again. Always allow remembers it.";
}

internal sealed class PromptForm : Form
{
    public PromptChoice Choice { get; private set; } = PromptChoice.Block;

    private PromptForm(PromptRequest request)
    {
        Theme.Style(this);
        Text = ProductText.Name + " — " + request.Title;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        TopMost = true;
        ClientSize = new Size(640, 640);
        var details = Theme.ReadOnlyDetails(request.Details, new Point(16, 16), new Size(608, 220));
        var ask = new AiAskBar(() => request.Title, () => request.Details)
        {
            Location = new Point(16, 244),
            Size = new Size(608, 246),
        };
        var block = Theme.Primary(request.BlockLabel ?? "Block");
        var allow = Theme.Secondary(request.AllowLabel ?? PromptLabels.AllowOnce);
        var trust = Theme.Secondary(request.TrustLabel ?? PromptLabels.TrustDefault);
        trust.Enabled = request.OfferTrust;
        block.Click += (_, _) => Close(PromptChoice.Block);
        allow.Click += (_, _) => Close(PromptChoice.AllowOnce);
        trust.Click += (_, _) => Close(PromptChoice.Trust);
        var inspect = Theme.Secondary(AlertForm.InspectText);
        inspect.Enabled = AlertForm.Guard is not null;
        inspect.Click += (_, _) =>
        {
            // Looking closer does not answer the question: the prompt stays open and still waits for a choice.
            if (AlertForm.Guard is { } guard)
                ExaminationForm.Open(this, guard, new InspectRequest(null, request.Title, request.Details, null, null));
        };
        var hint = Theme.Body(request.Hint ?? PromptLabels.Hint);
        hint.Dock = DockStyle.Bottom;
        hint.AutoSize = false;
        hint.Height = 64;
        hint.Padding = new Padding(16, 0, 16, 0);
        // Buttons sit in a row that grows with the text, so they never overlap on a scaled display.
        var buttons = Theme.ButtonRow(block, allow, trust, inspect);
        AcceptButton = block;
        CancelButton = request.FailureChoice == PromptChoice.AllowOnce ? allow : block;
        var body = new Panel { Dock = DockStyle.Fill };
        body.Controls.Add(details);
        body.Controls.Add(ask);
        Controls.Add(body);
        Controls.Add(hint);
        Controls.Add(buttons);
        ActiveControl = block;
    }

    public static PromptChoice ShowPrompt(PromptRequest request)
    {
        using var form = new PromptForm(request);
        form.ShowDialog();
        return form.Choice;
    }

    private void Close(PromptChoice choice)
    {
        Choice = choice;
        DialogResult = DialogResult.OK;
        Close();
    }
}

internal sealed class AlertForm : Form
{
    internal const string InspectText = "Inspect (Surgery Room)…";

    /// <summary>The guard the tray talks to, so the alert can open the Examination window. Set once when the tray starts.</summary>
    internal static IGuardControl? Guard { get; set; }

    private readonly string _title;
    private readonly string _body;
    private readonly Action<string, string>? _inspect;

    private AlertForm(string title, string body, Action<string, string>? inspect)
    {
        _title = title;
        _body = body;
        _inspect = inspect;
        Theme.Style(this);
        Text = ProductText.Name;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        TopMost = true;
        ClientSize = new Size(560, 520);
        // Docked layout: the heading wraps and takes the room it needs, the AI box keeps its height at the bottom,
        // and the details fill what is left, so nothing overlaps when the display is scaled or the heading is long.
        var heading = Theme.Heading(title);
        heading.AutoSize = true;
        heading.Dock = DockStyle.Top;
        heading.Padding = new Padding(16, 14, 16, 8);
        var shown = body + "\r\n\r\n" + ProductText.NotPerfect;
        var details = Theme.ReadOnlyDetails(shown, Point.Empty, Size.Empty);
        details.Dock = DockStyle.Fill;
        var detailsHost = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16, 0, 16, 6) };
        detailsHost.Controls.Add(details);
        var ask = new AiAskBar(() => title, () => shown) { Dock = DockStyle.Fill };
        var askHost = new Panel { Dock = DockStyle.Bottom, Height = 232, Padding = new Padding(16, 4, 16, 6) };
        askHost.Controls.Add(ask);
        var inspectButton = Theme.Secondary(InspectText);
        inspectButton.Click += (_, _) => Inspect();
        var close = Theme.Primary("Close");
        close.Click += (_, _) => Close();
        Button? restore = null;
        if (BackupReminder.IsNotice(title, body))
        {
            restore = Theme.Primary(RestorePointCreation.ButtonText);
            restore.Click += async (_, _) => await CreateRestorePointAsync(restore);
        }
        var content = new Panel { Dock = DockStyle.Fill };
        content.Controls.Add(detailsHost);
        content.Controls.Add(askHost);
        content.Controls.Add(heading);
        Controls.Add(content);
        // Wrap a long heading within the window width (less the padding) instead of running off the edge.
        void FitHeading() => heading.MaximumSize = new Size(Math.Max(120, content.ClientSize.Width), 0);
        content.ClientSizeChanged += (_, _) => FitHeading();
        FitHeading();
        Controls.Add(restore is null ? Theme.ButtonRow(inspectButton, close) : Theme.ButtonRow(restore, inspectButton, close));
        AcceptButton = close;
        ActiveControl = close;
    }

    private async Task CreateRestorePointAsync(Button button)
    {
        button.Enabled = false;
        UseWaitCursor = true;
        try
        {
            var reply = await RestorePointPrompt.CreateAsync(Guard);
            if (!IsDisposed)
                RestorePointPrompt.ShowResult(this, reply);
        }
        catch (Exception ex)
        {
            Log.Error("Creating a restore point from an alert failed. " + ex.Message);
            if (!IsDisposed)
                MessageBox.Show(this, "That did not work: " + ex.Message, ProductText.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            if (!IsDisposed)
            {
                UseWaitCursor = false;
                button.Enabled = true;
            }
        }
    }

    /// <summary>Opens the Examination window for this alert, matched the same way as a clicked corner notice.</summary>
    private void Inspect()
    {
        try
        {
            if (_inspect is not null)
                _inspect(_title, _body);
            else if (Guard is { } guard)
                ExaminationForm.Open(null, guard, new InspectRequest(null, _title, _body, null, null));
            else
                return;
        }
        catch (Exception ex)
        {
            Log.Error("Opening the Examination window from an alert failed. " + ex.Message);
        }
    }

    public static void ShowAlert(string title, string body)
    {
        var form = new AlertForm(title, body, null);
        form.Show();
    }
}

internal static class YesNoGrok
{
    public static bool Ask(string title, string details)
    {
        using var form = new Form();
        Theme.Style(form);
        form.Text = ProductText.Name;
        form.FormBorderStyle = FormBorderStyle.FixedDialog;
        form.MaximizeBox = false;
        form.MinimizeBox = false;
        form.TopMost = true;
        form.ClientSize = new Size(640, 420);
        var text = Theme.ReadOnlyDetails(details, new Point(16, 16), new Size(608, 100));
        var ask = new AiAskBar(() => title, () => details)
        {
            Location = new Point(16, 124),
            Size = new Size(608, 226),
        };
        var yes = Theme.Primary("Yes, this was me");
        var no = Theme.Secondary("No, restore it");
        var accepted = false;
        yes.Click += (_, _) => { accepted = true; form.Close(); };
        no.Click += (_, _) => { accepted = false; form.Close(); };
        var body = new Panel { Dock = DockStyle.Fill };
        body.Controls.Add(text);
        body.Controls.Add(ask);
        form.Controls.Add(body);
        form.Controls.Add(Theme.ButtonRow(yes, no));
        form.ActiveControl = no;
        form.ShowDialog();
        return accepted;
    }
}
