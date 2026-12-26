using ServeAndProtect.Core;
#if WINDOWS
using System.Reflection;
using Xunit;

namespace ServeAndProtect.App.UiTests;

public class ToastLayoutUiTests
{
    private const string Body = "Microsoft Defender detected malware or other potentially unwanted software.\r\nThreat: Trojan:Win32/Yomal!rfn\r\nPath: file:_C:\\Users\\tony.TONYCUBED\\Downloads\\Bloodborne [FitGirl Repack]\\setup.exe\r\nEvent: 1116\r\nTime: 2026-12-13 22:18:28";

    private static ToastForm Make(string title, string body)
    {
        var ctor = typeof(ToastForm).GetConstructors(BindingFlags.NonPublic | BindingFlags.Instance).Single();
        Action nop = () => { };
        Action<string, string> inspect = (_, _) => { };
        Action create = () => { };
        return (ToastForm)ctor.Invoke(new object[] { title, body, nop, nop, inspect, create });
    }

    private static void Arrange(ToastForm toast, int dpi) =>
        typeof(ToastForm).GetMethod("ArrangeForTest", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(toast, new object[] { dpi });

    [Theory]
    [InlineData(96)]
    [InlineData(144)]
    [InlineData(192)]
    [InlineData(240)]
    public void HeadingTextAndButtonsAreInsideTheNoticeAtEveryScale(int dpi)
    {
        using var toast = Make("Defender found malware", Body);
        Arrange(toast, dpi);
        var (client, buttons, heading, body) = toast.Snapshot();
        Assert.Equal(2, buttons.Count);
        Assert.Contains(buttons, b => b.Text == "Open Quarantine");
        Assert.Contains(buttons, b => b.Text == "Dismiss");
        foreach (var button in buttons)
        {
            Assert.True(button.Bounds.Width > 0 && button.Bounds.Height > 0, button.Text + " has no size");
            Assert.True(client.Contains(button.Bounds), $"{button.Text} {button.Bounds} is outside {client} at {dpi} dpi");
        }

        Assert.True(client.Contains(heading), $"heading {heading} outside {client}");
        Assert.True(body.Height > 0 && client.Contains(body), $"text {body} outside {client}");
        var hint = toast.Controls.OfType<Label>().Single(label => label.Text == "Click to inspect");
        Assert.True(client.Contains(hint.Bounds), $"hint {hint.Bounds} outside {client} at {dpi} dpi");
        Assert.True(hint.Bounds.Height > 0 && body.Bottom <= hint.Top && hint.Bottom <= buttons.Min(b => b.Bounds.Top), "the Click to inspect hint is misplaced");
        Assert.Equal(Cursors.Hand, toast.Cursor);
        Assert.True(heading.Bottom <= body.Top && body.Bottom <= buttons.Min(b => b.Bounds.Top), "heading, text and buttons overlap");
        Assert.False(buttons[0].Bounds.IntersectsWith(buttons[1].Bounds), "buttons overlap");
    }

    [Theory]
    [InlineData(96)]
    [InlineData(144)]
    [InlineData(192)]
    [InlineData(240)]
    public void TheBackupReminderNoticeHasACreateRestorePointButtonInsideTheWindow(int dpi)
    {
        using var toast = Make("Backup reminder", "Weekly backup reminder. No restore point was found. File History is not set up.");
        Arrange(toast, dpi);
        var (client, buttons, heading, body) = toast.Snapshot();
        Assert.Equal(2, buttons.Count);
        Assert.Contains(buttons, b => b.Text == "Create restore point");
        Assert.Contains(buttons, b => b.Text == "Dismiss");
        Assert.DoesNotContain(buttons, b => b.Text == "Open Quarantine");
        foreach (var button in buttons)
        {
            Assert.True(button.Bounds.Width > 0 && button.Bounds.Height > 0, button.Text + " has no size");
            Assert.True(client.Contains(button.Bounds), $"{button.Text} {button.Bounds} is outside {client} at {dpi} dpi");
        }

        Assert.True(client.Contains(heading), $"heading {heading} outside {client}");
        Assert.True(body.Height > 0 && client.Contains(body), $"text {body} outside {client}");
        Assert.False(buttons[0].Bounds.IntersectsWith(buttons[1].Bounds), "buttons overlap");
    }

    [Fact]
    public void FoundAndBlockedForTheSameFileAreOneNotice()
    {
        var key = ToastNotice.Parse("Defender found malware", Body).Key;
        Assert.Equal(key, ToastNotice.Parse("Defender blocked or removed malware", Body.Replace("Event: 1116", "Event: 1117", StringComparison.Ordinal)).Key);
    }
}
#endif
