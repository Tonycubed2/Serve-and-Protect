using System.Reflection;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class ProductReleaseTests
{
    [Fact]
    public void Version_label_comes_from_the_assembly_version()
    {
        Assert.Equal("v" + ProductVersion.Display, ProductRelease.VersionLabel);
        Assert.StartsWith("v", ProductRelease.VersionLabel, StringComparison.Ordinal);
        Assert.Contains(ProductVersion.Display, ProductRelease.VersionLabel, StringComparison.Ordinal);
        var props = File.ReadAllText(Path.Combine(Repo.Root(), "Directory.Build.props"));
        Assert.Contains("<Version>" + ProductVersion.Display + "</Version>", props, StringComparison.Ordinal);
    }

    [Fact]
    public void Release_date_comes_from_embedded_build_metadata()
    {
        var metadata = typeof(ProductRelease).Assembly
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .Single(attribute => attribute.Key == ProductRelease.MetadataKey)
            .Value;
        Assert.True(ProductRelease.TryParseMetadata(metadata, out var stamped));
        Assert.Equal(stamped, ProductRelease.Date);
        Assert.Equal(ProductRelease.FormatDate(stamped), ProductRelease.DateLabel);
        Assert.StartsWith("Released ", ProductRelease.DateLabel, StringComparison.Ordinal);
        Assert.Matches(@"^Released [A-Z][a-z]{2} \d{1,2}, \d{4}$", ProductRelease.DateLabel);
    }

    [Theory]
    [InlineData(2026, 12, 28, "Released Dec 28, 2026")]
    [InlineData(2026, 1, 5, "Released Jan 5, 2026")]
    [InlineData(2026, 11, 30, "Released Nov 30, 2026")]
    public void Date_label_is_formatted_for_a_person(int year, int month, int day, string expected)
    {
        Assert.Equal(expected, ProductRelease.FormatDate(new DateOnly(year, month, day)));
    }

    [Fact]
    public void Missing_or_invalid_metadata_falls_back_cleanly()
    {
        var written = new DateOnly(2026, 6, 1);
        var today = new DateOnly(2026, 12, 28);
        Assert.Equal(new DateOnly(2026, 12, 28), ProductRelease.ResolveDate("2026-12-28", written, today));
        Assert.Equal(written, ProductRelease.ResolveDate(null, written, today));
        Assert.Equal(written, ProductRelease.ResolveDate("not-a-date", written, today));
        Assert.Equal(written, ProductRelease.ResolveDate("28/12/2026", written, today));
        Assert.Equal(today, ProductRelease.ResolveDate(" ", null, today));
        Assert.False(ProductRelease.TryParseMetadata("Dec 28, 2026", out _));
        Assert.True(ProductRelease.TryParseMetadata(" 2026-12-28 ", out var parsed));
        Assert.Equal(new DateOnly(2026, 12, 28), parsed);
    }

    [Fact]
    public void Release_notes_exist_for_this_version()
    {
        var notes = Path.Combine(Repo.Root(), "docs", "release-notes", ProductVersion.Display + ".md");
        Assert.True(File.Exists(notes), notes);
        var text = File.ReadAllText(notes);
        Assert.Contains(ProductVersion.Display, text, StringComparison.Ordinal);
        Assert.Contains("version", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("release date", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Build_props_stamp_the_release_date_at_build_time()
    {
        var props = File.ReadAllText(Path.Combine(Repo.Root(), "Directory.Build.props"));
        Assert.Contains("UtcNow", props, StringComparison.Ordinal);
        Assert.Contains("yyyy-MM-dd", props, StringComparison.Ordinal);
        Assert.Contains("<AssemblyMetadata Include=\"ReleaseDate\"", props, StringComparison.Ordinal);
    }
}
