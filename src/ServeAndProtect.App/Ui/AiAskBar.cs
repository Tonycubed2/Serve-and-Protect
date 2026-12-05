using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class AiWebsite
{
    public static string Open(AiProvider provider, string kind, string? details)
    {
        var link = AiReview.Website(provider, kind, details);
        string clipboard;
        try
        {
            Clipboard.SetText(link.Question);
            clipboard = "The question was copied to the clipboard.";
        }
        catch (Exception ex)
        {
            clipboard = "The question could not be copied (" + ex.Message + ").";
        }

        Process.Start(new ProcessStartInfo(link.OpenUrl) { UseShellExecute = true });
        var name = AiProviderCatalog.DisplayName(provider);
        if (link.PrefillsQuestion)
            return "Opened " + name + " with the question in the address. " + clipboard + " No API was called.";

        return name + " was opened without the question because it was too long for the address. " + clipboard + " Paste it there. Nothing was sent automatically.";
    }
}

internal sealed class AiAskBar : Panel
{
    private readonly Func<string> _kind;
    private readonly Func<string> _details;
    private readonly Label _note;
    private readonly TextBox _answer;

    public AiAskBar(Func<string> kind, Func<string> details)
    {
        _kind = kind;
        _details = details;
        Height = 150;
        BackColor = Theme.Background;
        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 40,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = false,
            BackColor = Theme.Background,
        };
        foreach (var provider in AiProviderCatalog.All)
        {
            var captured = provider;
            var button = Theme.Secondary(ButtonText(captured));
            button.Click += async (_, _) => await AskAsync(captured, button);
            buttons.Controls.Add(button);
        }

        _note = new Label
        {
            Dock = DockStyle.Top,
            Height = 56,
            ForeColor = Theme.Muted,
            AutoEllipsis = false,
            AutoSize = false,
        };
        _answer = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            BackColor = Theme.Card,
            ForeColor = Theme.Text,
            BorderStyle = BorderStyle.None,
        };
        Controls.Add(_answer);
        Controls.Add(_note);
        Controls.Add(buttons);
    }

    public static void ShowDialog(IWin32Window? owner, string kind, string details)
    {
        using var form = new Form();
        Theme.Style(form);
        form.Text = ProductText.Name + " — ask about this";
        form.FormBorderStyle = FormBorderStyle.FixedDialog;
        form.MaximizeBox = false;
        form.MinimizeBox = false;
        form.ClientSize = new Size(640, 360);
        var bar = new AiAskBar(() => kind, () => details) { Dock = DockStyle.Fill };
        form.Controls.Add(bar);
        form.ShowDialog(owner);
    }

    private static string StatusText(string name, AiAskResult result)
    {
        if (result.Failed)
            return name + " did not answer." + (string.IsNullOrWhiteSpace(result.Model) ? "" : " Model: " + result.Model + ".");
        var text = name + " answered";
        if (!string.IsNullOrWhiteSpace(result.Model))
            text += " using " + result.Model;
        text += ". The API was asked to search the web. It may still answer without searching.";
        if (result.ChoseAutomaticAfterRetirement && result.RetiredModel is not null)
            text += " Your saved model (" + result.RetiredModel + ") is no longer available.";
        return text;
    }

    private static string ButtonText(AiProvider provider)
    {
        var name = AiProviderCatalog.DisplayName(provider);
        return SecretStore.HasAiKey(provider) ? "Ask " + name : "Open " + name;
    }

    private async Task AskAsync(AiProvider provider, Button button)
    {
        var name = AiProviderCatalog.DisplayName(provider);
        if (!SecretStore.HasAiKey(provider))
        {
            _note.Text = AiWebsite.Open(provider, _kind(), _details());
            return;
        }

        button.Enabled = false;
        _note.Text = "Asking " + name + " with the saved account. Web search was requested. Nothing is sent until this click.";
        try
        {
            var result = await AiAsker.AskAsync(provider, AiReview.Question(_kind(), _details()));
            _answer.Text = result.Text;
            _note.Text = StatusText(name, result);
        }
        catch (Exception ex)
        {
            _answer.Text = SecretRedactor.Redact(ex.Message);
            _note.Text = name + " did not answer. " + SecretRedactor.Redact(ex.Message);
        }
        finally
        {
            button.Enabled = true;
        }
    }
}
