using System.Reflection;
#if WINDOWS
using Xunit;

namespace ServeAndProtect.App.UiTests;

public class AlertLayoutUiTests
{
    private const string Title = "Possible encryption stopped";
    private const string Body = "A program changed many files quickly.\r\nPath: C:\\Users\\tony.TONYCUBED\\Downloads\\example\\setup.exe\r\nIt was paused. Open the Examination window to look closer.";

    private static Form Make(Type type, params object?[] args)
    {
        var ctor = type.GetConstructors(BindingFlags.NonPublic | BindingFlags.Instance).Single(c => c.GetParameters().Length == args.Length);
        return (Form)ctor.Invoke(args);
    }

    /// <summary>
    /// Lays the form out as it would be on a screen with <paramref name="dpi"/>: fonts grow with the DPI, and every
    /// bound is scaled from the 96-dpi design. The window is never shown, and its size does not depend on the
    /// screen size of the test machine.
    /// </summary>
    private static void ScaleLike(Form form, int dpi)
    {
        _ = form.Handle;
        form.PerformLayout();
        if (dpi == 96)
            return;
        var factor = dpi / 96f;
        ScaleFonts(form, factor);
        form.ClientSize = new Size((int)Math.Round(form.ClientSize.Width * factor), (int)Math.Round(form.ClientSize.Height * factor));
        ScaleBounds(form, factor);
        form.PerformLayout();
    }

    private static void ScaleFonts(Control parent, float factor)
    {
        // Record every font first: assigning a container's font changes the font its children inherit,
        // so scaling while walking would multiply nested controls more than once.
        var fonts = Descendants(parent).Select(c => (Control: c, Font: c.Font)).ToList();
        foreach (var (control, font) in fonts)
            control.Font = new Font(font.FontFamily, font.Size * factor, font.Style);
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
    /// Containers are sized by their dock, anchors or the layout panel that holds them, so only the sizes that a
    /// container sets itself are scaled: fixed heights of controls docked to the top or bottom, fixed widths of
    /// controls docked left or right, and children placed by absolute position.
    /// </summary>
    private static void ScaleBounds(Control parent, float factor)
    {
        foreach (Control child in parent.Controls)
        {
            var b = child.Bounds;
            int R(int v) => (int)Math.Round(v * factor);
            if (parent is FlowLayoutPanel || child.Dock == DockStyle.Fill)
            {
                // laid out by the parent
            }
            else if (child.Dock == DockStyle.Top || child.Dock == DockStyle.Bottom)
                child.Height = R(b.Height);
            else if (child.Dock == DockStyle.Left || child.Dock == DockStyle.Right)
                child.Width = R(b.Width);
            else if (child.Dock == DockStyle.None)
                child.SetBounds(R(b.X), R(b.Y), R(b.Width), R(b.Height));
            if (child.Dock == DockStyle.None && parent is not FlowLayoutPanel && (child.Anchor & AnchorStyles.Right) == 0 && child is not Button)
                child.Width = R(b.Width);
            ScaleBounds(child, factor);
        }
    }

    private static Rectangle InForm(Form form, Control control)
    {
        var bounds = control.Bounds;
        for (Control? parent = control.Parent; parent is not null && parent != form; parent = parent.Parent)
            bounds.Offset(parent.Left, parent.Top);
        return bounds;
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

    private static void CheckLayout(Form form, int dpi)
    {
        form.PerformLayout();
        var dump = $"dpi {dpi}, device {form.DeviceDpi}, client {form.ClientRectangle}: " + string.Join(" | ", Descendants(form).Select(c => $"{c.GetType().Name} '{c.Text}' dock={c.Dock} font={c.Font.Size:0.#} {InForm(form, c)}"));
        var client = form.ClientRectangle;
        // The forms are not shown (no window appears), so Control.Visible is false for everything; use the designed visibility.
        var visible = Descendants(form).Where(c => DesignedVisible(c) && c.Width > 0 && c.Height > 0).ToList();
        foreach (var control in visible)
        {
            var bounds = InForm(form, control);
            Assert.True(client.Contains(bounds), $"{control.GetType().Name} '{control.Text}' {bounds} is outside {client} at {dpi} dpi. Layout: {dump}");
        }

        var buttons = visible.OfType<Button>().ToList();
        Assert.Contains(buttons, b => b.Text == AlertForm.InspectText);
        for (var i = 0; i < buttons.Count; i++)
            for (var j = i + 1; j < buttons.Count; j++)
                Assert.False(InForm(form, buttons[i]).IntersectsWith(InForm(form, buttons[j])), $"{buttons[i].Text} overlaps {buttons[j].Text} at {dpi} dpi");

        // Text areas (details, AI question boxes) must not cover each other or the heading.
        var areas = visible.Where(c => c is TextBox || (c is Label label && label.Font.Bold && label.Font.Size > form.Font.Size)).ToList();
        for (var i = 0; i < areas.Count; i++)
            for (var j = i + 1; j < areas.Count; j++)
            {
                if (areas[i].Contains(areas[j]) || areas[j].Contains(areas[i]))
                    continue;
                Assert.False(InForm(form, areas[i]).IntersectsWith(InForm(form, areas[j])), $"{areas[i].GetType().Name} overlaps {areas[j].GetType().Name} at {dpi} dpi");
            }

        var details = visible.OfType<TextBox>().First(t => t.Text.StartsWith(Body.Substring(0, 20), StringComparison.Ordinal) || t.Multiline);
        Assert.True(InForm(form, details).Height >= 40, $"details too short at {dpi} dpi: {InForm(form, details)}");
    }

    [Theory]
    [InlineData(96)]
    [InlineData(144)]
    [InlineData(192)]
    [InlineData(240)]
    public void TheAlertDialogHasAnInspectButtonAndNothingOverlaps(int dpi)
    {
        string? seenTitle = null;
        using var alert = Make(typeof(AlertForm), Title, Body, (Action<string, string>)((t, _) => seenTitle = t));
        ScaleLike(alert, dpi);
        CheckLayout(alert, dpi);
        var inspect = Descendants(alert).OfType<Button>().Single(b => b.Text == AlertForm.InspectText);
        typeof(Button).GetMethod("OnClick", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(inspect, new object[] { EventArgs.Empty });
        Assert.Equal(Title, seenTitle);
        Assert.False(alert.IsDisposed, "Inspect must not close the alert");
    }

    [Theory]
    [InlineData(96)]
    [InlineData(240)]
    public void ALongAlertHeadingWrapsWithoutCoveringTheDetails(int dpi)
    {
        using var alert = Make(typeof(AlertForm), "Microsoft Defender found malware or other potentially unwanted software and took action on it", Body, (Action<string, string>)((_, _) => { }));
        ScaleLike(alert, dpi);
        CheckLayout(alert, dpi);
    }

    [Theory]
    [InlineData(96)]
    [InlineData(144)]
    [InlineData(192)]
    [InlineData(240)]
    public void TheFindingQuestionHasAnInspectButtonAndNothingOverlaps(int dpi)
    {
        using var prompt = Make(typeof(PromptForm), new PromptRequest(Title, Body, true, null));
        ScaleLike(prompt, dpi);
        CheckLayout(prompt, dpi);
        Assert.Contains(Descendants(prompt).OfType<Button>(), b => b.Text == "Block");
    }

    [Theory]
    [InlineData(96)]
    [InlineData(240)]
    public void TheArchivePasswordQuestionOffersDeleteAndKeepsTheLayout(int dpi)
    {
        using var prompt = Make(typeof(PromptForm), new PromptRequest(
            "Password-locked archive",
            Body,
            false,
            BlockLabel: "Delete the archive",
            AllowLabel: "Keep it, this is mine",
            Hint: "Delete the archive sends the listed files to the Recycle Bin.",
            FailureChoice: PromptChoice.AllowOnce));
        ScaleLike(prompt, dpi);
        CheckLayout(prompt, dpi);
        Assert.Contains(Descendants(prompt).OfType<Button>(), b => b.Text == "Delete the archive");
        Assert.Contains(Descendants(prompt).OfType<Button>(), b => b.Text == "Keep it, this is mine");
        Assert.DoesNotContain(Descendants(prompt).OfType<Button>(), b => b.Text == "Block");
    }

    [Theory]
    [InlineData(96)]
    [InlineData(144)]
    [InlineData(192)]
    [InlineData(240)]
    public void TheBackupReminderAlertHasACreateRestorePointButtonAndNothingOverlaps(int dpi)
    {
        using var alert = Make(typeof(AlertForm), "Backup reminder", "Weekly backup reminder. No restore point was found. File History is not set up.", (Action<string, string>)((_, _) => { }));
        ScaleLike(alert, dpi);
        CheckLayout(alert, dpi);
        Assert.Contains(Descendants(alert).OfType<Button>(), b => b.Text == "Create restore point");
        Assert.Contains(Descendants(alert).OfType<Button>(), b => b.Text == AlertForm.InspectText);
    }

    [Theory]
    [InlineData(96)]
    [InlineData(240)]
    public void AMalwareAlertDoesNotOfferCreateRestorePoint(int dpi)
    {
        using var alert = Make(typeof(AlertForm), Title, Body, (Action<string, string>)((_, _) => { }));
        ScaleLike(alert, dpi);
        CheckLayout(alert, dpi);
        Assert.DoesNotContain(Descendants(alert).OfType<Button>(), b => b.Text == "Create restore point");
    }
}
#endif
