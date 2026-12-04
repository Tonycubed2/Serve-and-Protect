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
        ClientSize = new Size(640, 460);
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
            Size = new Size(608, 360),
        };
        var block = Theme.Primary("Block");
        var allow = Theme.Secondary("Allow once");
        var trust = Theme.Secondary("Trust this exact file");
        trust.Enabled = request.OfferTrust;
        block.Location = new Point(16, 400);
        allow.Location = new Point(140, 400);
        trust.Location = new Point(280, 400);
        block.Click += (_, _) => Close(PromptChoice.Block);
        allow.Click += (_, _) => Close(PromptChoice.AllowOnce);
        trust.Click += (_, _) => Close(PromptChoice.Trust);
        AcceptButton = block;
        CancelButton = block;
        Controls.Add(details);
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
        ClientSize = new Size(560, 320);
        var heading = Theme.Heading(title);
        heading.Location = new Point(16, 16);
        var details = new TextBox
        {
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            Text = body + "\r\n\r\n" + ProductText.NotPerfect,
            BackColor = Theme.Card,
            ForeColor = Theme.Text,
            BorderStyle = BorderStyle.None,
            Location = new Point(16, 64),
            Size = new Size(528, 190),
        };
        var close = Theme.Primary("Close");
        close.Location = new Point(16, 270);
        close.Click += (_, _) => Close();
        Controls.Add(heading);
        Controls.Add(details);
        Controls.Add(close);
    }

    public static void ShowAlert(string title, string body)
    {
        var form = new AlertForm(title, body);
        form.Show();
    }
}
