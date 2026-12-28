using System.Globalization;
using System.Reflection;

namespace ServeAndProtect.Core;

/// <summary>
/// Version and release-date text for the main window. The version comes from the
/// assembly informational version. The date comes from AssemblyMetadata
/// "ReleaseDate" (yyyy-MM-dd), stamped at build time.
/// </summary>
public static class ProductRelease
{
    public const string MetadataKey = "ReleaseDate";

    /// <summary>Main-window version text, such as v0.5.19.</summary>
    public static string VersionLabel => "v" + ProductVersion.Display;

    /// <summary>Release date of this build, from embedded metadata or a fallback.</summary>
    public static DateOnly Date => ResolveDate(ReadMetadata(), ReadAssemblyWriteDate(), DateOnly.FromDateTime(DateTime.UtcNow));

    /// <summary>Human-readable release date, such as Released Dec 28, 2026.</summary>
    public static string DateLabel => FormatDate(Date);

    public static string FormatDate(DateOnly date) =>
        "Released " + date.ToString("MMM d, yyyy", CultureInfo.InvariantCulture);

    /// <summary>
    /// Uses embedded yyyy-MM-dd metadata when it is present and valid. Otherwise
    /// uses the assembly file date, then <paramref name="utcToday"/>.
    /// </summary>
    public static DateOnly ResolveDate(string? metadata, DateOnly? assemblyWriteDate, DateOnly utcToday)
    {
        if (TryParseMetadata(metadata, out var parsed))
            return parsed;
        if (assemblyWriteDate is DateOnly written)
            return written;
        return utcToday;
    }

    public static bool TryParseMetadata(string? metadata, out DateOnly date)
    {
        date = default;
        if (string.IsNullOrWhiteSpace(metadata))
            return false;
        return DateOnly.TryParseExact(metadata.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out date);
    }

    private static string? ReadMetadata()
    {
        foreach (var attribute in typeof(ProductRelease).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>())
        {
            if (string.Equals(attribute.Key, MetadataKey, StringComparison.Ordinal))
                return attribute.Value;
        }

        return null;
    }

    private static DateOnly? ReadAssemblyWriteDate()
    {
        try
        {
            var path = typeof(ProductRelease).Assembly.Location;
            if (string.IsNullOrEmpty(path) || !File.Exists(path))
                return null;
            return DateOnly.FromDateTime(File.GetLastWriteTimeUtc(path));
        }
        catch (Exception)
        {
            return null;
        }
    }
}
