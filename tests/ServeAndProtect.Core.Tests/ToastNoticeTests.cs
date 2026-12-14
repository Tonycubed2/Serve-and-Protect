using Xunit;

namespace ServeAndProtect.Core.Tests;

public class ToastNoticeTests
{
    private static string App(params string[] parts) => File.ReadAllText(Path.Combine(new[] { Repo.Root(), "src", "ServeAndProtect.App" }.Concat(parts).ToArray())).Replace("\r\n", "\n", StringComparison.Ordinal);

    private const string Found = "Microsoft Defender detected malware or other potentially unwanted software.\r\nThreat: Trojan:Win32/Yomal!rfn\r\nPath: file:_C:\\Users\\tony.TONYCUBED\\Downloads\\Bloodborne [FitGirl Repack]\\setup.exe\r\nEvent: 1116\r\nTime: 2026-12-13 22:18:28";
    private const string Acted = "Microsoft Defender took action to protect this PC.\r\nThreat: Trojan:Win32/Yomal!rfn\r\nPath: file:_C:\\Users\\tony.TONYCUBED\\Downloads\\Bloodborne [FitGirl Repack]\\setup.exe\r\nEvent: 1117\r\nTime: 2026-12-13 22:19:02";

    [Fact]
    public void TheFourDefenderEventsForOneFileAreOneNotice()
    {
        var keys = new[]
        {
            ToastNotice.Parse("Defender found malware", Found).Key,
            ToastNotice.Parse("Defender found malware", Found.Replace("22:18:28", "22:18:30", StringComparison.Ordinal)).Key,
            ToastNotice.Parse("Defender blocked or removed malware", Acted).Key,
            ToastNotice.Parse("Defender found malware", Found.Replace("setup.exe", "SETUP.EXE", StringComparison.Ordinal)).Key,
        };
        Assert.Single(keys.Distinct());
    }

    [Fact]
    public void ADifferentFileOrThreatIsADifferentNotice()
    {
        var key = ToastNotice.Parse("Defender found malware", Found).Key;
        Assert.NotEqual(key, ToastNotice.Parse("Defender found malware", Found.Replace("setup.exe", "vodka-launcher.exe", StringComparison.Ordinal)).Key);
        Assert.NotEqual(key, ToastNotice.Parse("Defender found malware", Found.Replace("Yomal!rfn", "Wacatac.H!ml", StringComparison.Ordinal)).Key);
    }

    [Fact]
    public void ADefenderNoticeShowsOneLineWithTheThreatAndTheFileName()
    {
        var notice = ToastNotice.Parse("Defender found malware", Found);
        Assert.Equal("Trojan:Win32/Yomal!rfn in setup.exe", notice.Line);
        Assert.True(notice.IsDefender);
        Assert.DoesNotContain("\\", notice.Line, StringComparison.Ordinal);
    }

    [Fact]
    public void OtherNoticesKeepTheirOwnKeyAndAShortText()
    {
        var a = ToastNotice.Parse("Protection started", "Protection is running.");
        var b = ToastNotice.Parse("Protection stopped", "Protection is running.");
        Assert.NotEqual(a.Key, b.Key);
        Assert.Equal(a.Key, ToastNotice.Parse("Protection started", "Protection is running.").Key);
        Assert.Equal("Protection is running.", a.Text());
        var longText = ToastNotice.Parse("Startup entry quarantined", new string('x', 400));
        Assert.True(longText.Line.Length <= 140);
    }

    [Fact]
    public void RepeatsAreCountedInTheHeading()
    {
        Assert.Equal("Defender found malware", ToastNotice.Heading("Defender found malware", 1));
        Assert.Equal("Defender found malware (3)", ToastNotice.Heading("Defender found malware", 3));
        Assert.Equal(10000, ToastNotice.LifetimeMs);
    }

    [Theory]
    [InlineData(96)]
    [InlineData(144)]
    [InlineData(192)]
    [InlineData(240)]
    public void TheComputedLayoutKeepsHeadingTextAndButtonsInside(int dpi)
    {
        double f = dpi / 96.0;
        (int, int) S(int w, int h) => ((int)Math.Ceiling(w * f), (int)Math.Ceiling(h * f));
        var layout = ToastLayout.Compute(dpi, S(300, 24), S(230, 22), new[] { S(140, 42), S(83, 44) });
        Assert.True(ToastLayout.AllInside(layout));
        Assert.True(layout.Title.Y + layout.Title.H <= layout.Body.Y);
        Assert.True(layout.Body.Y + layout.Body.H <= layout.Buttons[0].Y);
        Assert.True(layout.Buttons[0].X + layout.Buttons[0].W <= layout.Buttons[1].X);
        // The window grows with the scale.
        Assert.True(layout.Height >= (int)(120 * f));
    }

    [Fact]
    public void TheNoticeWindowIsSizedFromItsContentNotByAutoSize()
    {
        var toast = App("Ui", "ToastForm.cs");
        Assert.DoesNotContain("AutoSize = true;\n        AutoSizeMode", toast, StringComparison.Ordinal);
        Assert.DoesNotContain("DockStyle.Fill", toast, StringComparison.Ordinal);
        Assert.Contains("ToastLayout.Compute(", toast, StringComparison.Ordinal);
        Assert.Contains("ClientSize = new Size(layout.Width, layout.Height);", toast, StringComparison.Ordinal);
        Assert.Contains("ToastNotice.LifetimeMs", toast, StringComparison.Ordinal);
        Assert.Contains("MouseIsOver()", toast, StringComparison.Ordinal);
        // At most one notice window: a repeat updates it, a different notice waits.
        Assert.Contains("private static ToastForm? _open;", toast, StringComparison.Ordinal);
        Assert.DoesNotContain("List<ToastForm>", toast, StringComparison.Ordinal);
        Assert.Contains("Waiting.Enqueue(", toast, StringComparison.Ordinal);
    }
}

internal static class ParsedExtensions
{
    public static string Text(this ToastNotice.Parsed parsed) => parsed.Line;
}
