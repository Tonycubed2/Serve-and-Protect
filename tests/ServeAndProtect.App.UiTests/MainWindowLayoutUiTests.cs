using ServeAndProtect.Core;
#if WINDOWS
using System.Reflection;
using Xunit;

namespace ServeAndProtect.App.UiTests;

public class MainWindowLayoutUiTests
{
    private static MainForm MakeMainWindow()
    {
        var form = new MainForm(new UserConfig { AlertEmail = "alerts@example.com" });
        form.ApplyStatus(new GuardStatus
        {
            Defender = "Microsoft Defender real-time protection is on.",
            Pause = "Real-time protection is on until a checked program is running.",
            Hosts = "The hosts file is watched.",
            Dns = "DNS settings are watched.",
            Restore = "System Restore protection is on, including while a checked program is running.",
            Ransomware = ProductText.RansomwareWatch,
            Mail = "Outlook via smtp.office365.com to alerts@example.com",
        });
        return form;
    }

    private static IEnumerable<Control> Descendants(Control parent)
    {
        foreach (Control child in parent.Controls)
        {
            yield return child;
            foreach (var inner in Descendants(child))
                yield return inner;
        }
    }

    private static Rectangle InForm(Form form, Control control)
    {
        var bounds = control.Bounds;
        for (Control? parent = control.Parent; parent is not null && parent != form; parent = parent.Parent)
            bounds.Offset(parent.Left, parent.Top);
        return bounds;
    }

    private static bool DesignedVisible(Control control)
    {
        for (Control? c = control; c is not null && c is not Form; c = c.Parent)
        {
            if (!(bool)typeof(Control).GetMethod("GetState", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(c, new object[] { 2 })!)
                return false;
        }

        return true;
    }

    /// <summary>
    /// Lays the form out as it would be on a screen with <paramref name="dpi"/>: fonts grow with the DPI, and the
    /// client size is scaled from the 96-dpi design. LayoutChrome then measures wrapping text with those fonts.
    /// </summary>
    private static void ScaleLike(Form form, int dpi)
    {
        _ = form.Handle;
        form.PerformLayout();
        if (dpi == 96)
            return;

        var factor = dpi / 96f;
        var fonts = Descendants(form).Select(c => (Control: c, Font: c.Font)).ToList();
        form.Font = new Font(form.Font.FontFamily, form.Font.Size * factor, form.Font.Style);
        foreach (var (control, font) in fonts)
            control.Font = new Font(font.FontFamily, font.Size * factor, font.Style);

        form.ClientSize = new Size(
            (int)Math.Round(form.ClientSize.Width * factor),
            (int)Math.Round(form.ClientSize.Height * factor));
        foreach (var logo in Descendants(form).OfType<PictureBox>())
            logo.Size = new Size((int)Math.Round(logo.Width * factor), (int)Math.Round(logo.Height * factor));
        form.PerformLayout();
    }

    private static Size MeasureLabel(Label label)
    {
        // AutoSize labels are only as wide as their unwrapped text; constraining MeasureText to that
        // width can wrap a single line and report a false clip.
        if (label.AutoSize)
            return TextRenderer.MeasureText(label.Text ?? "", label.Font, Size.Empty, TextFormatFlags.NoPrefix);
        var flags = TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl | TextFormatFlags.NoPrefix;
        return TextRenderer.MeasureText(label.Text ?? "", label.Font, new Size(Math.Max(1, label.Width), int.MaxValue), flags);
    }

    private static void AssertLabelsFit(Form form, int dpi)
    {
        form.PerformLayout();
        var client = form.ClientRectangle;
        var labels = Descendants(form).OfType<Label>().Where(c => DesignedVisible(c) && c.Width > 0 && c.Height > 0).ToList();
        Assert.NotEmpty(labels);
        foreach (var label in labels)
        {
            var measured = MeasureLabel(label);
            Assert.True(measured.Width <= label.Width + 2,
                $"Label '{label.Text}' measured width {measured.Width} exceeds label width {label.Width} at {dpi} dpi.");
            Assert.True(measured.Height <= label.Height + 2,
                $"Label '{label.Text}' measured height {measured.Height} exceeds label height {label.Height} at {dpi} dpi.");
            Assert.True(label.Parent is not null && label.Parent.ClientRectangle.Contains(label.Bounds),
                $"Label '{label.Text}' {label.Bounds} is outside parent {label.Parent?.ClientRectangle} at {dpi} dpi.");
            Assert.True(client.Contains(InForm(form, label)),
                $"Label '{label.Text}' {InForm(form, label)} is outside form {client} at {dpi} dpi.");
        }
    }

    private static void AssertButtonsFit(MainForm form, int dpi)
    {
        form.PerformLayout();
        var strip = form.ButtonStrip;
        var client = form.ClientRectangle;
        var buttons = strip.Controls.OfType<Button>().Where(DesignedVisible).ToList();
        Assert.Contains(buttons, b => b.Text == "Updates");
        Assert.Contains(buttons, b => b.Text == "Defender protection");
        Assert.True(buttons.Count >= 14, "the main window should keep every action button");
        foreach (var button in buttons)
        {
            Assert.True(button.Width > 0 && button.Height > 0, button.Text + " has no size");
            Assert.True(strip.ClientRectangle.Contains(button.Bounds),
                $"{button.Text} {button.Bounds} is outside the button strip {strip.ClientRectangle} at {dpi} dpi");
            Assert.True(client.Contains(InForm(form, button)),
                $"{button.Text} {InForm(form, button)} is outside the form {client} at {dpi} dpi");
            var parentBounds = InForm(form, strip);
            Assert.True(parentBounds.Contains(InForm(form, button)),
                $"{button.Text} is clipped by the button strip at {dpi} dpi");
        }

        for (var i = 0; i < buttons.Count; i++)
            for (var j = i + 1; j < buttons.Count; j++)
                Assert.False(InForm(form, buttons[i]).IntersectsWith(InForm(form, buttons[j])),
                    $"{buttons[i].Text} overlaps {buttons[j].Text} at {dpi} dpi");
    }

    [Theory]
    [InlineData(96)]
    [InlineData(144)]
    [InlineData(192)]
    [InlineData(240)]
    public void Main_window_labels_and_buttons_fit_at_every_scale(int dpi)
    {
        using var form = MakeMainWindow();
        ScaleLike(form, dpi);
        AssertLabelsFit(form, dpi);
        AssertButtonsFit(form, dpi);

        var banner = Descendants(form).OfType<Label>().Single(label => label.Text.Contains(ProductText.AddsToDefender, StringComparison.Ordinal));
        Assert.Contains(ProductText.NotPerfect, banner.Text, StringComparison.Ordinal);
        Assert.Contains("kernel driver", banner.Text, StringComparison.Ordinal);
        var status = Descendants(form).OfType<Label>().Select(label => label.Text).ToList();
        Assert.Contains(ProductText.RansomwareWatch, status);
        Assert.DoesNotContain(ProductText.NotPerfect, status);
    }

    [Theory]
    [InlineData(96)]
    [InlineData(144)]
    [InlineData(192)]
    public void Main_window_labels_and_buttons_fit_after_resize(int dpi)
    {
        using var form = MakeMainWindow();
        ScaleLike(form, dpi);
        var factor = dpi / 96f;
        foreach (var size in new[] { new Size(980, 800), new Size(860, 740), new Size(1200, 900) })
        {
            form.ClientSize = new Size((int)Math.Round(size.Width * factor), (int)Math.Round(size.Height * factor));
            form.PerformLayout();
            AssertLabelsFit(form, dpi);
            AssertButtonsFit(form, dpi);
        }
    }
}
#endif
