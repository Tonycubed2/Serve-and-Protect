using System.Globalization;
using System.Text.Json;

namespace ServeAndProtect.Core;

/// <summary>GitHub Releases JSON, including pre-releases. Drafts and tags without assets stay in the list so Newest can skip them.</summary>
public static class ReleaseParser
{
    public static List<ReleaseInfo> Parse(string json)
    {
        using var document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Array)
            throw new InvalidDataException("GitHub Releases did not return a list.");
        var list = new List<ReleaseInfo>();
        foreach (var item in document.RootElement.EnumerateArray())
        {
            var assets = new List<ReleaseAsset>();
            if (item.TryGetProperty("assets", out var assetArray) && assetArray.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assetArray.EnumerateArray())
                {
                    assets.Add(new ReleaseAsset(
                        Text(asset, "name"),
                        Text(asset, "browser_download_url"),
                        asset.TryGetProperty("size", out var size) && size.TryGetInt64(out var bytes) ? bytes : 0,
                        asset.TryGetProperty("digest", out var digest) && digest.ValueKind == JsonValueKind.String ? digest.GetString() : null));
                }
            }

            list.Add(new ReleaseInfo(
                Text(item, "tag_name"),
                Text(item, "name"),
                Text(item, "body"),
                item.TryGetProperty("prerelease", out var pre) && pre.ValueKind == JsonValueKind.True,
                item.TryGetProperty("draft", out var draft) && draft.ValueKind == JsonValueKind.True,
                item.TryGetProperty("published_at", out var published) && published.ValueKind == JsonValueKind.String && DateTimeOffset.TryParse(published.GetString(), out var when) ? when : null,
                assets,
                Text(item, "html_url")));
        }

        return list;
    }

    private static string Text(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : "";
}

/// <summary>HTTPS-only GitHub hosts, ETag caching and unauthenticated rate-limit handling.</summary>
public static class UpdateHttpPolicy
{
    public static readonly string[] AllowedHosts =
    [
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    ];

    public const int MaxRedirects = 5;

    public static bool IsAllowedDownloadUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri))
            return false;
        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            return false;
        if (!string.IsNullOrEmpty(uri.UserInfo))
            return false;
        return AllowedHosts.Any(host => uri.Host.Equals(host, StringComparison.OrdinalIgnoreCase));
    }

    public static bool IsNotModified(int statusCode) => statusCode == 304;

    public static bool IsRateLimited(int statusCode, string? remainingHeader) =>
        statusCode is 403 or 429
        || (int.TryParse(remainingHeader, NumberStyles.Integer, CultureInfo.InvariantCulture, out var remaining) && remaining <= 0 && statusCode is 403 or 429);

    public static bool ShouldUseCachedBody(int statusCode, string? requestEtag, string? cachedEtag, string? cachedBody) =>
        IsNotModified(statusCode)
        && !string.IsNullOrWhiteSpace(cachedBody)
        && (string.IsNullOrWhiteSpace(requestEtag) || string.IsNullOrWhiteSpace(cachedEtag)
            || string.Equals(requestEtag.Trim(), cachedEtag.Trim(), StringComparison.Ordinal));

    /// <summary>When GitHub asks the client to wait, honor Retry-After or X-RateLimit-Reset. Otherwise wait one hour.</summary>
    public static DateTimeOffset RateLimitRetryAt(string? retryAfter, string? rateLimitResetUnix, DateTimeOffset now)
    {
        if (int.TryParse(retryAfter, NumberStyles.Integer, CultureInfo.InvariantCulture, out var seconds) && seconds > 0)
            return now.AddSeconds(Math.Min(seconds, 24 * 60 * 60));
        if (long.TryParse(rateLimitResetUnix, NumberStyles.Integer, CultureInfo.InvariantCulture, out var unix) && unix > 0)
        {
            var reset = DateTimeOffset.FromUnixTimeSeconds(unix);
            if (reset > now)
                return reset;
        }

        return now.Add(UpdatePolicy.HourlyInterval);
    }

    public static bool WaitingOnRateLimit(DateTimeOffset? retryAt, DateTimeOffset now) =>
        retryAt is DateTimeOffset when && when > now;
}

/// <summary>Size bounds for the installer download. A truncated or swapped file is rejected before it is run.</summary>
public static class UpdateDownloadPolicy
{
    public const long MinInstallerBytes = 500_000;
    public const long MaxInstallerBytes = 80_000_000;

    public static bool DeclaredSizeLooksSane(long size) =>
        size >= MinInstallerBytes && size <= MaxInstallerBytes;

    public static bool DownloadedSizeLooksSane(long declared, long downloaded, long? contentLength)
    {
        if (downloaded < MinInstallerBytes || downloaded > MaxInstallerBytes)
            return false;
        if (declared > 0 && declared != downloaded)
            return false;
        if (contentLength is long length && length > 0 && length != downloaded)
            return false;
        return true;
    }
}

/// <summary>Failed installs of one version back off so a broken release is not retried every hour.</summary>
public static class UpdateAttemptPolicy
{
    public const int MaxFailuresPerVersion = 5;
    public static readonly TimeSpan MaxBackoff = TimeSpan.FromHours(24);

    public static TimeSpan BackoffAfter(int failures)
    {
        if (failures <= 0)
            return TimeSpan.Zero;
        var hours = Math.Min(MaxBackoff.TotalHours, Math.Pow(2, failures - 1));
        return TimeSpan.FromHours(hours);
    }

    public static bool ShouldRetry(string? failedVersion, int failures, DateTimeOffset? nextRetry, string candidateVersion, DateTimeOffset now, bool force)
    {
        if (force)
            return true;
        if (string.IsNullOrWhiteSpace(failedVersion) || !failedVersion.Equals(candidateVersion, StringComparison.OrdinalIgnoreCase))
            return true;
        if (failures >= MaxFailuresPerVersion)
            return false;
        return nextRetry is null || nextRetry.Value <= now;
    }

    public static (int Failures, DateTimeOffset NextRetry) RecordFailure(string? previousVersion, int previousFailures, string version, DateTimeOffset now)
    {
        var failures = previousVersion is not null && previousVersion.Equals(version, StringComparison.OrdinalIgnoreCase)
            ? previousFailures + 1
            : 1;
        return (failures, now + BackoffAfter(failures));
    }
}

/// <summary>Silent Inno Setup arguments and the protected staging layout.</summary>
public static class SilentInstallPlan
{
    public const string UpdatesFolderName = "updates";
    public const string InProgressFileName = "in-progress.json";
    public const string StateFileName = "state.json";
    public const string CacheFileName = "releases-cache.json";
    public const string LogFileName = "setup.log";

    public static string Arguments(string logPath) =>
        "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /LOG=\"" + logPath.Trim('"') + "\"";

    public static bool ArgumentsAreSilent(string? arguments)
    {
        if (string.IsNullOrWhiteSpace(arguments))
            return false;
        return arguments.Contains("/VERYSILENT", StringComparison.OrdinalIgnoreCase)
            && arguments.Contains("/SUPPRESSMSGBOXES", StringComparison.OrdinalIgnoreCase)
            && arguments.Contains("/NORESTART", StringComparison.OrdinalIgnoreCase)
            && arguments.Contains("/SP-", StringComparison.OrdinalIgnoreCase)
            && !arguments.Contains("runas", StringComparison.OrdinalIgnoreCase);
    }

    public static string InstallerFileName(string version) =>
        "ServeAndProtect-Setup-" + version.Trim().TrimStart('v', 'V') + ".exe";
}

/// <summary>A verified installer the service is about to run, or is running, so guards leave it alone.</summary>
public sealed class UpdateInProgress
{
    public string InstallerPath { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string Version { get; set; } = "";
    public DateTimeOffset StartedAt { get; set; }
}

/// <summary>Last check, versions and the last result, written where the tray can read them.</summary>
public sealed class UpdateStatus
{
    public DateTimeOffset? LastCheck { get; set; }
    public DateTimeOffset? LastUpdated { get; set; }
    public string? LastUpdatedVersion { get; set; }
    public string CurrentVersion { get; set; } = "";
    public string? LatestVersion { get; set; }
    public string? LastResult { get; set; }
    public string? LastError { get; set; }
    public string? ETag { get; set; }
    public DateTimeOffset? RateLimitRetryAt { get; set; }
    public string? FailedVersion { get; set; }
    public int FailedAttempts { get; set; }
    public DateTimeOffset? NextRetryAt { get; set; }
    public bool AutoUpdate { get; set; } = true;
    public bool UpdateAvailable { get; set; }
    public string? ReleaseNotes { get; set; }
    public string? ReleaseName { get; set; }
    public bool Prerelease { get; set; }
    public bool Deferred { get; set; }
    public string? DeferredVersion { get; set; }
    public string? DeferredReason { get; set; }
    public DateTimeOffset? NextCheck { get; set; }
    public bool GameActive { get; set; }
    public string? GameReason { get; set; }
    public string ScheduleMode { get; set; } = "interval";
    public int IntervalMinutes { get; set; } = UpdateSchedule.DefaultIntervalMinutes;
    public string DailyTime { get; set; } = "03:00";
    public string WeeklyDays { get; set; } = "Sunday";
    public string WeeklyTime { get; set; } = "03:00";
    public string? ScheduleSummary { get; set; }

    public string Summary()
    {
        var current = string.IsNullOrWhiteSpace(CurrentVersion) ? "?" : CurrentVersion;
        var latest = string.IsNullOrWhiteSpace(LatestVersion) ? "unknown" : LatestVersion;
        var check = UpdateHistory.FormatTimestamp(LastCheck);
        var updated = UpdateHistory.FormatTimestamp(LastUpdated);
        var next = AutoUpdate ? UpdateHistory.FormatTimestamp(NextCheck) : "automatic updates are off";
        var result = string.IsNullOrWhiteSpace(LastResult) ? "no update has run yet" : LastResult;
        var error = string.IsNullOrWhiteSpace(LastError) ? "" : " Last error: " + LastError;
        var deferred = Deferred ? " " + GameDetection.DeferredMessage(DeferredVersion) + "." : "";
        return "This PC has " + current + ". Latest on GitHub: " + latest + ". Last updated: " + updated
            + ". Last check: " + check + ". Next check: " + next + ". " + result + "." + deferred + error;
    }
}

/// <summary>Recognises Serve and Protect's own verified installer while an update is running.</summary>
public static class UpdateGuard
{
    public static readonly TimeSpan InProgressWindow = TimeSpan.FromMinutes(20);

    public static bool MarkerIsFresh(UpdateInProgress? marker, DateTimeOffset now) =>
        marker is not null
        && !string.IsNullOrWhiteSpace(marker.InstallerPath)
        && marker.StartedAt <= now.AddMinutes(1)
        && now - marker.StartedAt <= InProgressWindow;

    public static bool IsOwnUpdater(string? processPath, UpdateInProgress? marker, DateTimeOffset now, string? updatesFolder = null)
    {
        if (string.IsNullOrWhiteSpace(processPath))
            return false;
        if (MarkerIsFresh(marker, now) && WinPath.SamePath(processPath, marker!.InstallerPath))
            return true;
        if (string.IsNullOrWhiteSpace(updatesFolder) || !WinPath.IsUnder(processPath, updatesFolder))
            return false;
        var name = WinPath.FileName(processPath);
        return UpdatePolicy.IsInstallerAsset(name) && MarkerIsFresh(marker, now);
    }
}
