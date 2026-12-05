using ServeAndProtect.Core;

namespace ServeAndProtect;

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
        ClientSize = new Size(640, 560);
        var details = new TextBox
        {
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            Text = request.Details,
            BackColor = Theme.Card,
            ForeColor = Theme.Text,
            BorderStyle = BorderStyle.None,
            Location = new Point(16, 16),
            Size = new Size(608, 220),
        };
        var ask = new AiAskBar(() => request.Title, () => request.Details)
        {
            Location = new Point(16, 244),
            Size = new Size(608, 150),
        };
        var block = Theme.Primary("Block");
        var allow = Theme.Secondary("Allow once");
        var trust = Theme.Secondary(request.TrustLabel ?? "Trust this exact file");
        trust.Enabled = request.OfferTrust;
        block.Location = new Point(16, 500);
        allow.Location = new Point(140, 500);
        trust.Location = new Point(280, 500);
        block.Click += (_, _) => Close(PromptChoice.Block);
        allow.Click += (_, _) => Close(PromptChoice.AllowOnce);
        trust.Click += (_, _) => Close(PromptChoice.Trust);
        AcceptButton = block;
        CancelButton = block;
        Controls.Add(details);
        Controls.Add(ask);
        Controls.Add(block);
        Controls.Add(allow);
        Controls.Add(trust);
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
        var details = new TextBox
        {
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            Text = shown,
            BackColor = Theme.Card,
            ForeColor = Theme.Text,
            BorderStyle = BorderStyle.None,
            Location = new Point(16, 64),
            Size = new Size(528, 160),
        };
        var ask = new AiAskBar(() => title, () => shown)
        {
            Location = new Point(16, 232),
            Size = new Size(528, 180),
        };
        var close = Theme.Primary("Close");
        close.Location = new Point(16, 460);
        close.Click += (_, _) => Close();
        Controls.Add(heading);
        Controls.Add(details);
        Controls.Add(ask);
        Controls.Add(close);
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
        var text = new TextBox
        {
            Multiline = true,
            ReadOnly = true,
            Text = details,
            BackColor = Theme.Card,
            ForeColor = Theme.Text,
            BorderStyle = BorderStyle.None,
            Location = new Point(16, 16),
            Size = new Size(608, 100),
        };
        var ask = new AiAskBar(() => title, () => details)
        {
            Location = new Point(16, 124),
            Size = new Size(608, 180),
        };
        var yes = Theme.Primary("Yes, this was me");
        var no = Theme.Secondary("No, restore it");
        yes.Location = new Point(16, 360);
        no.Location = new Point(190, 360);
        var accepted = false;
        yes.Click += (_, _) => { accepted = true; form.Close(); };
        no.Click += (_, _) => { accepted = false; form.Close(); };
        form.Controls.Add(text);
        form.Controls.Add(ask);
        form.Controls.Add(yes);
        form.Controls.Add(no);
        form.ShowDialog();
        return accepted;
    }
}
