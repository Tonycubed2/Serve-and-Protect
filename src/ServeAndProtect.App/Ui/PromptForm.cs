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
        var block = Theme.Primary("Block");
        var allow = Theme.Secondary(PromptLabels.AllowOnce);
        var trust = Theme.Secondary(request.TrustLabel ?? PromptLabels.TrustDefault);
        trust.Enabled = request.OfferTrust;
        block.Click += (_, _) => Close(PromptChoice.Block);
        allow.Click += (_, _) => Close(PromptChoice.AllowOnce);
        trust.Click += (_, _) => Close(PromptChoice.Trust);
        var hint = Theme.Body(PromptLabels.Hint);
        hint.Dock = DockStyle.Bottom;
        hint.AutoSize = false;
        hint.Height = 64;
        hint.Padding = new Padding(16, 0, 16, 0);
        // Buttons sit in a row that grows with the text, so they never overlap on a scaled display.
        var buttons = Theme.ButtonRow(block, allow, trust);
        AcceptButton = block;
        CancelButton = block;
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
    private AlertForm(string title, string body)
    {
        Theme.Style(this);
        Text = ProductText.Name;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        TopMost = true;
        ClientSize = new Size(560, 520);
        var heading = Theme.Heading(title);
        heading.Location = new Point(16, 16);
        var shown = body + "\r\n\r\n" + ProductText.NotPerfect;
        var details = Theme.ReadOnlyDetails(shown, new Point(16, 64), new Size(528, 160));
        var ask = new AiAskBar(() => title, () => shown)
        {
            Location = new Point(16, 232),
            Size = new Size(528, 222),
        };
        var close = Theme.Primary("Close");
        close.Click += (_, _) => Close();
        var content = new Panel { Dock = DockStyle.Fill };
        content.Controls.Add(heading);
        content.Controls.Add(details);
        content.Controls.Add(ask);
        Controls.Add(content);
        Controls.Add(Theme.ButtonRow(close));
        ActiveControl = close;
    }

    public static void ShowAlert(string title, string body)
    {
        var form = new AlertForm(title, body);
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
