using ServeAndProtect.Core;
#if WINDOWS
using System.Drawing.Imaging;
using Xunit;

namespace ServeAndProtect.App.UiTests;

public class MainWindowVersionUiTests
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

    private static Size MeasureSingleLine(Label label) =>
        TextRenderer.MeasureText(label.Text ?? "", label.Font, Size.Empty, TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);

    private static Label Named(Form form, string name) =>
        Descendants(form).OfType<Label>().Single(label => label.Name == name);

    private static string LogoPath()
    {
        var besideApp = Path.Combine(Path.GetDirectoryName(typeof(MainForm).Assembly.Location) ?? "", "Assets", "logo.png");
        if (File.Exists(besideApp))
            return besideApp;

        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "src", "ServeAndProtect.App", "Assets", "logo.png");
            if (File.Exists(candidate))
                return candidate;
            dir = dir.Parent;
        }

        throw new FileNotFoundException("Serve and Protect logo.png");
    }

    private static bool LogoContains(Color color)
    {
        using var bitmap = new Bitmap(LogoPath());
        var data = bitmap.LockBits(new Rectangle(0, 0, bitmap.Width, bitmap.Height), ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
        try
        {
            var stride = Math.Abs(data.Stride);
            var bytes = new byte[stride * bitmap.Height];
            System.Runtime.InteropServices.Marshal.Copy(data.Scan0, bytes, 0, bytes.Length);
            for (var y = 0; y < bitmap.Height; y++)
            {
                var row = y * stride;
                for (var x = 0; x < bitmap.Width; x++)
                {
                    var i = row + x * 4;
                    if (bytes[i + 3] < 250)
                        continue;
                    if (bytes[i + 2] == color.R && bytes[i + 1] == color.G && bytes[i] == color.B)
                        return true;
                }
            }
        }
        finally
        {
            bitmap.UnlockBits(data);
        }

        return false;
    }

    [Fact]
    public void Logo_green_matches_a_pixel_in_the_logo_swoosh()
    {
        Assert.True(LogoContains(Theme.LogoGreen),
            $"Theme.LogoGreen #{Theme.LogoGreen.R:X2}{Theme.LogoGreen.G:X2}{Theme.LogoGreen.B:X2} is not a pixel in the logo.");
        Assert.True(Theme.LogoGreen.G > Theme.LogoGreen.R + 40);
        Assert.True(Theme.LogoGreen.G > Theme.LogoGreen.B + 40);
    }

    [Theory]
    [InlineData(96)]
    [InlineData(144)]
    [InlineData(192)]
    [InlineData(240)]
    public void Main_window_shows_version_and_release_date_in_logo_green(int dpi)
    {
        using var form = MakeMainWindow();
        ScaleLike(form, dpi);
        form.PerformLayout();

        var version = Named(form, "AppVersion");
        var date = Named(form, "ReleaseDate");
        var banner = Descendants(form).OfType<Label>().Single(label => label.Text.Contains(ProductText.AddsToDefender, StringComparison.Ordinal));
        var logo = Descendants(form).OfType<PictureBox>().First();

        Assert.Equal(ProductRelease.VersionLabel, version.Text);
        Assert.Equal("v" + ProductVersion.Display, version.Text);
        Assert.Equal(ProductRelease.DateLabel, date.Text);
        Assert.Matches(@"^Released [A-Z][a-z]{2} \d{1,2}, \d{4}$", date.Text);
        Assert.Equal(Theme.LogoGreen.ToArgb(), version.ForeColor.ToArgb());
        Assert.Equal(Theme.LogoGreen.ToArgb(), date.ForeColor.ToArgb());
        Assert.True(version.Font.Bold, "version number should be bold");
        Assert.True(version.Font.Size >= date.Font.Size * 1.6f,
            $"version {version.Font.Size}pt should be much larger than the date {date.Font.Size}pt at {dpi} dpi");
        Assert.True(version.Font.Size >= form.Font.Size * 1.8f,
            $"version {version.Font.Size}pt should be huge compared with body {form.Font.Size}pt at {dpi} dpi");

        var versionBounds = InForm(form, version);
        var dateBounds = InForm(form, date);
        var bannerBounds = InForm(form, banner);
        var logoBounds = InForm(form, logo);
        Assert.True(versionBounds.Left >= logoBounds.Right - 2, $"version should sit to the right of the logo at {dpi} dpi");
        Assert.True(versionBounds.Top >= bannerBounds.Bottom - 2, $"version should sit below the disclaimer at {dpi} dpi");
        Assert.True(dateBounds.Top >= versionBounds.Bottom - 2, $"release date should sit below the version at {dpi} dpi");
        Assert.False(versionBounds.IntersectsWith(bannerBounds), $"version overlaps the disclaimer at {dpi} dpi");
        Assert.False(versionBounds.IntersectsWith(logoBounds), $"version overlaps the logo at {dpi} dpi");
        Assert.False(dateBounds.IntersectsWith(bannerBounds), $"date overlaps the disclaimer at {dpi} dpi");
        Assert.False(dateBounds.IntersectsWith(logoBounds), $"date overlaps the logo at {dpi} dpi");
        Assert.False(versionBounds.IntersectsWith(dateBounds), $"version overlaps the date at {dpi} dpi");

        AssertFits(form, version, dpi);
        AssertFits(form, date, dpi);
        Assert.True(version.Height >= MeasureSingleLine(version).Height,
            $"version label is shorter than its text at {dpi} dpi");
        Assert.True(version.Width >= MeasureSingleLine(version).Width,
            $"version label is narrower than its text at {dpi} dpi");
    }

    [Theory]
    [InlineData(96)]
    [InlineData(144)]
    [InlineData(192)]
    public void Version_and_release_date_stay_visible_after_resize(int dpi)
    {
        using var form = MakeMainWindow();
        ScaleLike(form, dpi);
        var factor = dpi / 96f;
        foreach (var size in new[] { new Size(980, 800), new Size(860, 740), new Size(1200, 900) })
        {
            form.ClientSize = new Size((int)Math.Round(size.Width * factor), (int)Math.Round(size.Height * factor));
            form.PerformLayout();
            var version = Named(form, "AppVersion");
            var date = Named(form, "ReleaseDate");
            Assert.Equal(ProductRelease.VersionLabel, version.Text);
            Assert.Equal(ProductRelease.DateLabel, date.Text);
            AssertFits(form, version, dpi);
            AssertFits(form, date, dpi);
        }
    }

    private static void AssertFits(Form form, Label label, int dpi)
    {
        var measured = MeasureSingleLine(label);
        Assert.True(measured.Width <= label.Width + 2,
            $"'{label.Text}' measured width {measured.Width} exceeds {label.Width} at {dpi} dpi.");
        Assert.True(measured.Height <= label.Height + 2,
            $"'{label.Text}' measured height {measured.Height} exceeds {label.Height} at {dpi} dpi.");
        Assert.True(label.Parent is not null && label.Parent.ClientRectangle.Contains(label.Bounds),
            $"'{label.Text}' {label.Bounds} is outside parent {label.Parent?.ClientRectangle} at {dpi} dpi.");
        Assert.True(form.ClientRectangle.Contains(InForm(form, label)),
            $"'{label.Text}' {InForm(form, label)} is outside form {form.ClientRectangle} at {dpi} dpi.");
    }
}
#endif
