using System.Reflection;
#if WINDOWS
using Xunit;

namespace ServeAndProtect.App.UiTests;

public class UpdatesWindowUiTests
{
    private static Form MakeUpdatesWindow()
    {
        var ctor = typeof(UpdateForm).GetConstructors(BindingFlags.NonPublic | BindingFlags.Instance)
            .Single(c => c.GetParameters().Length == 1);
        return (Form)ctor.Invoke(new object?[] { null });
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

    [Fact]
    public void Updates_window_shows_versions_schedule_and_actions_without_overlap()
    {
        using var form = MakeUpdatesWindow();
        _ = form.Handle;
        form.PerformLayout();
        Assert.Contains("Updates", form.Text, StringComparison.Ordinal);

        var texts = Descendants(form).Select(c => c.Text).ToList();
        Assert.Contains(texts, text => text.StartsWith("Current version:", StringComparison.Ordinal));
        Assert.Contains(texts, text => text.StartsWith("Latest available:", StringComparison.Ordinal));
        Assert.Contains(texts, text => text.StartsWith("Last updated:", StringComparison.Ordinal));
        Assert.Contains(texts, text => text.StartsWith("Last check:", StringComparison.Ordinal));
        Assert.Contains(texts, text => text.StartsWith("Next scheduled check:", StringComparison.Ordinal));
        Assert.Contains(texts, text => text.Contains("Install updates automatically", StringComparison.Ordinal));

        var buttons = Descendants(form).OfType<Button>().Where(DesignedVisible).ToList();
        Assert.Contains(buttons, b => b.Text == "Check for updates");
        Assert.Contains(buttons, b => b.Text == "Install now");
        Assert.Contains(buttons, b => b.Text == "Close");

        var client = form.ClientRectangle;
        var visible = Descendants(form).Where(c => DesignedVisible(c) && c.Width > 0 && c.Height > 0).ToList();
        foreach (var control in visible)
        {
            var bounds = InForm(form, control);
            Assert.True(client.Contains(bounds), $"{control.GetType().Name} '{control.Text}' {bounds} is outside {client}");
        }

        for (var i = 0; i < buttons.Count; i++)
            for (var j = i + 1; j < buttons.Count; j++)
                Assert.False(InForm(form, buttons[i]).IntersectsWith(InForm(form, buttons[j])), $"{buttons[i].Text} overlaps {buttons[j].Text}");
    }
}
#endif
