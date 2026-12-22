using System.Globalization;
using System.Reflection;

namespace ServeAndProtect.Core;

/// <summary>A semantic version such as 0.5.0 or 0.4.0-0c54229. Build metadata after '+' is ignored.</summary>
public readonly record struct AppVersion(int Major, int Minor, int Patch, string Prerelease) : IComparable<AppVersion>
{
    public bool IsPrerelease => Prerelease.Length > 0;

    public override string ToString() =>
        Major + "." + Minor + "." + Patch + (IsPrerelease ? "-" + Prerelease : "");

    public static bool TryParse(string? text, out AppVersion version)
    {
        version = default;
        if (string.IsNullOrWhiteSpace(text))
            return false;
        var value = text.Trim();
        if (value.StartsWith('v') || value.StartsWith('V'))
            value = value[1..];
        var plus = value.IndexOf('+');
        if (plus >= 0)
            value = value[..plus];
        var prerelease = "";
        var dash = value.IndexOf('-');
        if (dash >= 0)
        {
            prerelease = value[(dash + 1)..];
            value = value[..dash];
            if (prerelease.Length == 0)
                return false;
        }

        var parts = value.Split('.');
        if (parts.Length is < 2 or > 4)
            return false;
        var numbers = new int[3];
        for (var i = 0; i < parts.Length; i++)
        {
            if (!int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out var number) || number < 0)
                return false;
            if (i < 3)
                numbers[i] = number;
        }

        version = new AppVersion(numbers[0], numbers[1], numbers[2], prerelease);
        return true;
    }

    public static AppVersion Parse(string text) =>
        TryParse(text, out var version) ? version : throw new FormatException("Not a version: " + text);

    /// <summary>Semantic-version precedence: 0.5.0-beta &lt; 0.5.0 &lt; 0.5.1.</summary>
    public int CompareTo(AppVersion other)
    {
        var result = Major.CompareTo(other.Major);
        if (result != 0) return result;
        result = Minor.CompareTo(other.Minor);
        if (result != 0) return result;
        result = Patch.CompareTo(other.Patch);
        if (result != 0) return result;
        if (!IsPrerelease && !other.IsPrerelease) return 0;
        if (!IsPrerelease) return 1;
        if (!other.IsPrerelease) return -1;
        return ComparePrerelease(Prerelease, other.Prerelease);
    }

    public static bool operator <(AppVersion left, AppVersion right) => left.CompareTo(right) < 0;
    public static bool operator >(AppVersion left, AppVersion right) => left.CompareTo(right) > 0;
    public static bool operator <=(AppVersion left, AppVersion right) => left.CompareTo(right) <= 0;
    public static bool operator >=(AppVersion left, AppVersion right) => left.CompareTo(right) >= 0;

    private static int ComparePrerelease(string left, string right)
    {
        var a = left.Split('.');
        var b = right.Split('.');
        for (var i = 0; i < Math.Min(a.Length, b.Length); i++)
        {
            var aNumeric = int.TryParse(a[i], NumberStyles.None, CultureInfo.InvariantCulture, out var aNumber);
            var bNumeric = int.TryParse(b[i], NumberStyles.None, CultureInfo.InvariantCulture, out var bNumber);
            int result;
            if (aNumeric && bNumeric)
                result = aNumber.CompareTo(bNumber);
            else if (aNumeric)
                result = -1;
            else if (bNumeric)
                result = 1;
            else
                result = string.CompareOrdinal(a[i], b[i]);
            if (result != 0)
                return result;
        }

        return a.Length.CompareTo(b.Length);
    }
}

public static class ProductVersion
{
    /// <summary>The running build's version, from the assembly informational version (set by Directory.Build.props or -p:Version).</summary>
    public static AppVersion Current
    {
        get
        {
            var text = typeof(ProductVersion).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                ?? typeof(ProductVersion).Assembly.GetName().Version?.ToString(3);
            return AppVersion.TryParse(text, out var version) ? version : new AppVersion(0, 0, 0, "");
        }
    }

    public static string Display => Current.ToString();
}

public sealed record ReleaseAsset(string Name, string DownloadUrl, long Size, string? Digest);

public sealed record ReleaseInfo(string Tag, string Name, string Notes, bool Prerelease, bool Draft, DateTimeOffset? PublishedAt, IReadOnlyList<ReleaseAsset> Assets, string HtmlUrl)
{
    public AppVersion? Version => AppVersion.TryParse(Tag, out var version) ? version : null;
}

public sealed record UpdateOffer(ReleaseInfo Release, AppVersion Version, ReleaseAsset Installer, ReleaseAsset? ChecksumFile);

/// <summary>Picks the release to offer and how to check its download.</summary>
public static class UpdatePolicy
{
    public const string Owner = "Tonycubed2";
    public const string Repository = "Serve-and-Protect";
    public static string ReleasesApi => "https://api.github.com/repos/" + Owner + "/" + Repository + "/releases?per_page=30";
    public static readonly TimeSpan DailyInterval = TimeSpan.FromHours(24);
    public static readonly TimeSpan HourlyInterval = TimeSpan.FromHours(1);
    public static readonly TimeSpan StartupDelay = TimeSpan.FromMinutes(2);

    public static bool IsInstallerAsset(string name) =>
        name.StartsWith("ServeAndProtect-Setup-", StringComparison.OrdinalIgnoreCase)
        && name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);

    public static bool IsChecksumAsset(string name, string installerName) =>
        name.Equals(installerName + ".sha256", StringComparison.OrdinalIgnoreCase)
        || name.Equals("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The newest non-draft release with an installer and a published checksum that is newer than
    /// <paramref name="current"/>. Pre-releases are offered only when <paramref name="includePrereleases"/>
    /// is true. Empty tags (no installer or no checksum) and versions that are not strictly newer are skipped,
    /// so the updater never downgrades.
    /// </summary>
    public static UpdateOffer? Newest(AppVersion current, IEnumerable<ReleaseInfo> releases, bool includePrereleases)
    {
        UpdateOffer? best = null;
        foreach (var release in releases)
        {
            if (release.Draft || (release.Prerelease && !includePrereleases))
                continue;
            if (release.Version is not AppVersion version || version <= current)
                continue;
            var installer = release.Assets.FirstOrDefault(asset => IsInstallerAsset(asset.Name));
            if (installer is null)
                continue;
            if (!UpdateHttpPolicy.IsAllowedDownloadUrl(installer.DownloadUrl))
                continue;
            if (installer.Size > 0 && !UpdateDownloadPolicy.DeclaredSizeLooksSane(installer.Size))
                continue;
            var checksum = release.Assets.FirstOrDefault(asset => asset.Name.Equals(installer.Name + ".sha256", StringComparison.OrdinalIgnoreCase))
                ?? release.Assets.FirstOrDefault(asset => asset.Name.Equals("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase));
            if (checksum is null || !UpdateHttpPolicy.IsAllowedDownloadUrl(checksum.DownloadUrl))
                continue;
            if (best is not null && version <= best.Version)
                continue;
            best = new UpdateOffer(release, version, installer, checksum);
        }

        return best;
    }

    /// <summary>The expected SHA-256 (lowercase hex) from GitHub's "sha256:..." asset digest.</summary>
    public static string? FromDigest(string? digest)
    {
        if (string.IsNullOrWhiteSpace(digest))
            return null;
        var text = digest.Trim();
        if (!text.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
            return null;
        var hex = text[7..].Trim().ToLowerInvariant();
        return IsSha256Hex(hex) ? hex : null;
    }

    /// <summary>
    /// Reads a checksum file: either "hash" alone, "hash  file" or "hash *file" lines (sha256sum format).
    /// Returns the hash for <paramref name="fileName"/>, or the only hash when the file has one line without a name.
    /// </summary>
    public static string? FromChecksumFile(string text, string fileName)
    {
        string? lone = null;
        foreach (var raw in text.Replace("\r\n", "\n").Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
                continue;
            var parts = line.Split(new[] { ' ', '\t' }, 2, StringSplitOptions.RemoveEmptyEntries);
            var hex = parts[0].ToLowerInvariant();
            if (!IsSha256Hex(hex))
                continue;
            if (parts.Length == 1)
            {
                lone ??= hex;
                continue;
            }

            var name = parts[1].Trim().TrimStart('*');
            if (name.Equals(fileName, StringComparison.OrdinalIgnoreCase))
                return hex;
        }

        return lone;
    }

    public static bool IsSha256Hex(string? value) =>
        value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    public static bool HashMatches(string expectedHex, byte[] actualHash) =>
        IsSha256Hex(expectedHex?.ToLowerInvariant())
        && string.Equals(expectedHex!.ToLowerInvariant(), Convert.ToHexString(actualHash).ToLowerInvariant(), StringComparison.Ordinal);

    public static bool DueForDailyCheck(DateTimeOffset? lastCheck, DateTimeOffset now) =>
        lastCheck is null || now - lastCheck.Value >= DailyInterval || lastCheck.Value > now.AddHours(1);

    public static bool DueForHourlyCheck(DateTimeOffset? lastCheck, DateTimeOffset now) =>
        lastCheck is null || now - lastCheck.Value >= HourlyInterval || lastCheck.Value > now.AddMinutes(5);
}
