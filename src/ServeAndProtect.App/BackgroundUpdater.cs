using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Scheduled GitHub Releases check. When auto-update is on, the elevated service (or portable elevated
/// guard) downloads the installer over HTTPS, checks SHA-256, stages it in a SYSTEM-only folder and
/// runs a silent Inno Setup upgrade with no UAC prompt. Automatic installs wait while a game is running.
/// </summary>
internal static class BackgroundUpdater
{
    private static readonly object Gate = new();
    private static readonly HttpClient Http = CreateClient();
    private static CancellationTokenSource? _loop;
    private static int _busy;

    private static HttpClient CreateClient()
    {
        var handler = new HttpClientHandler { AllowAutoRedirect = false };
        var client = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(3) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("ServeAndProtect/" + ProductVersion.Display.Replace('+', '.'));
        client.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        return client;
    }

    public static void Start(CancellationToken stopping)
    {
        lock (Gate)
        {
            if (_loop is not null)
                return;
            _loop = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        }

        AppPaths.Ensure();
        AppPaths.TryApplyUpdatesAcl();
        ReconcileAfterRestart();
        RecordCurrentVersion();
        var token = _loop!.Token;
        _ = Task.Run(() => LoopAsync(token), token);
        var schedule = UpdateSchedule.FromSetup(SetupIniStore.Load());
        Log.Info("Background updater started. " + schedule.Describe());
    }

    public static void Stop()
    {
        try { _loop?.Cancel(); } catch { }
        _loop = null;
    }

    public static UpdateStatus CurrentStatus()
    {
        var settings = SetupIniStore.Load();
        var schedule = UpdateSchedule.FromSetup(settings);
        var status = LoadStatus();
        status.CurrentVersion = ProductVersion.Display;
        FillSchedule(status, schedule);
        FillGameState(status, settings);
        return status;
    }

    public static UpdateStatus SetAutoUpdate(bool enabled)
    {
        var schedule = UpdateSchedule.FromSetup(SetupIniStore.Load());
        schedule.AutoUpdate = enabled;
        return SetSchedule(schedule);
    }

    public static UpdateStatus SetSchedule(UpdateSchedule schedule)
    {
        var ini = SetupIniStore.Load();
        schedule.ApplyTo(ini);
        SetupIniStore.Save(ini);
        var status = LoadStatus();
        FillSchedule(status, schedule);
        status.LastResult = schedule.AutoUpdate ? "Automatic updates: " + schedule.Describe() : "Automatic updates are off.";
        if (!schedule.AutoUpdate)
        {
            status.Deferred = false;
            status.DeferredVersion = null;
            status.DeferredReason = null;
        }

        SaveStatus(status);
        Log.Info(status.LastResult);
        return CurrentStatus();
    }

    public static UpdateStatus SetSchedule(UpdateScheduleBody body) =>
        SetSchedule(new UpdateSchedule
        {
            AutoUpdate = body.AutoUpdate,
            Mode = UpdateSchedule.ParseMode(body.Mode),
            IntervalMinutes = body.IntervalMinutes,
            DailyTime = UpdateSchedule.ParseTime(body.DailyTime, UpdateSchedule.DefaultClockTime),
            WeeklyTime = UpdateSchedule.ParseTime(body.WeeklyTime, UpdateSchedule.DefaultClockTime),
            WeeklyDays = UpdateSchedule.ParseDays(body.WeeklyDays),
        });

    public static async Task<UpdateStatus> CheckNowAsync(bool force, bool installIfNewer, CancellationToken cancellationToken, bool manual = false)
    {
        return await RunCheckAsync(force, installIfNewer, cancellationToken, manual).ConfigureAwait(false);
    }

    private static async Task LoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            await Task.Delay(UpdatePolicy.StartupDelay, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                ReconcileAfterRestart();
                RecordCurrentVersion();
                var settings = SetupIniStore.Load();
                var schedule = UpdateSchedule.FromSetup(settings);
                var status = LoadStatus();
                FillGameState(status, settings);
                if (_busy == 0)
                    SaveStatus(status);
                if (!schedule.AutoUpdate)
                {
                    // Manual checks still run from the Updates window.
                }
                else if (UpdateHttpPolicy.WaitingOnRateLimit(status.RateLimitRetryAt, DateTimeOffset.Now))
                {
                    Log.Info("Update check is waiting for GitHub's rate limit to reset.");
                }
                else if (GameDetection.ShouldResumeDeferredInstall(status.Deferred, schedule.AutoUpdate, status.GameActive))
                {
                    Log.Info("The game has closed. Continuing the deferred update.");
                    await RunCheckAsync(force: true, installIfNewer: true, cancellationToken, manual: false).ConfigureAwait(false);
                }
                else if (schedule.IsDue(status.LastCheck, DateTimeOffset.Now))
                {
                    await RunCheckAsync(force: false, installIfNewer: true, cancellationToken, manual: false).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception ex)
            {
                Log.Error("Scheduled update check failed. " + ex.Message);
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(30), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private static async Task<UpdateStatus> RunCheckAsync(bool force, bool installIfNewer, CancellationToken cancellationToken, bool manual = false)
    {
        if (Interlocked.CompareExchange(ref _busy, 1, 0) != 0)
            return CurrentStatus();
        try
        {
            AppPaths.Ensure();
            AppPaths.TryApplyUpdatesAcl();
            var settings = SetupIniStore.Load();
            var status = LoadStatus();
            status.CurrentVersion = ProductVersion.Display;
            FillSchedule(status, UpdateSchedule.FromSetup(settings));
            FillGameState(status, settings);

            if (!force && UpdateHttpPolicy.WaitingOnRateLimit(status.RateLimitRetryAt, DateTimeOffset.Now))
            {
                status.LastResult = "Waiting for GitHub's rate limit to reset.";
                SaveStatus(status);
                return CurrentStatus();
            }

            List<ReleaseInfo> releases;
            try
            {
                releases = await FetchReleasesAsync(status, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                status.LastCheck = DateTimeOffset.Now;
                status.LastError = ex.Message;
                status.LastResult = "The update check failed.";
                SaveStatus(status);
                Log.Error("Update check failed. " + ex.Message);
                return CurrentStatus();
            }

            status.LastCheck = DateTimeOffset.Now;
            status.RateLimitRetryAt = null;
            status.LastError = null;
            var offer = UpdatePolicy.Newest(ProductVersion.Current, releases, settings.IncludePrereleaseUpdates);
            if (offer is null)
            {
                status.LatestVersion = ProductVersion.Display;
                status.UpdateAvailable = false;
                status.ReleaseNotes = null;
                status.ReleaseName = null;
                status.LastResult = "This is the newest version.";
                SaveStatus(status);
                Log.Info("Update check: " + ProductVersion.Display + " is current.");
                return CurrentStatus();
            }

            status.LatestVersion = offer.Version.ToString();
            status.UpdateAvailable = true;
            status.ReleaseNotes = offer.Release.Notes;
            status.ReleaseName = offer.Release.Name;
            status.Prerelease = offer.Release.Prerelease;
            status.LastResult = "Version " + offer.Version + " is available.";
            SaveStatus(status);
            Log.Info("Update check: " + offer.Version + " is available (installed " + ProductVersion.Display + ").");

            if (!installIfNewer)
                return CurrentStatus();

            FillGameState(status, settings);
            if (GameDetection.ShouldDeferAutomaticInstall(installIfNewer, manual, status.GameActive))
            {
                status.Deferred = true;
                status.DeferredVersion = offer.Version.ToString();
                status.DeferredReason = status.GameReason;
                status.LastResult = GameDetection.DeferredMessage(offer.Version.ToString());
                SaveStatus(status);
                Log.Info(status.LastResult + (string.IsNullOrWhiteSpace(status.GameReason) ? "" : " " + status.GameReason));
                return CurrentStatus();
            }

            status.Deferred = false;
            status.DeferredVersion = null;
            status.DeferredReason = null;

            if (!UpdateAttemptPolicy.ShouldRetry(status.FailedVersion, status.FailedAttempts, status.NextRetryAt, offer.Version.ToString(), DateTimeOffset.Now, force))
            {
                status.LastResult = "Version " + offer.Version + " failed earlier; waiting before another try.";
                SaveStatus(status);
                Log.Info(status.LastResult);
                return CurrentStatus();
            }

            await InstallAsync(offer, status, cancellationToken).ConfigureAwait(false);
            return CurrentStatus();
        }
        finally
        {
            Interlocked.Exchange(ref _busy, 0);
        }
    }

    private static async Task InstallAsync(UpdateOffer offer, UpdateStatus status, CancellationToken cancellationToken)
    {
        string? path = null;
        try
        {
            path = await DownloadVerifiedAsync(offer, cancellationToken).ConfigureAwait(false);
            var hash = await HashFileAsync(path, cancellationToken).ConfigureAwait(false);
            WriteInProgress(new UpdateInProgress
            {
                InstallerPath = path,
                Sha256 = hash,
                Version = offer.Version.ToString(),
                StartedAt = DateTimeOffset.Now,
            });
            status.LastResult = "Installing version " + offer.Version + " silently.";
            status.LastError = null;
            SaveStatus(status);
            Log.Info("Starting the verified silent installer for " + offer.Version + ".");
            LaunchSilent(path);
        }
        catch (Exception ex)
        {
            Cleanup(path);
            ClearInProgress();
            var recorded = UpdateAttemptPolicy.RecordFailure(status.FailedVersion, status.FailedAttempts, offer.Version.ToString(), DateTimeOffset.Now);
            status.FailedVersion = offer.Version.ToString();
            status.FailedAttempts = recorded.Failures;
            status.NextRetryAt = recorded.NextRetry;
            status.LastError = ex.Message;
            status.LastResult = "The update to " + offer.Version + " did not install.";
            SaveStatus(status);
            Log.Error("Silent update failed. " + ex.Message);
        }
    }

    public static async Task<string> DownloadVerifiedAsync(UpdateOffer offer, CancellationToken cancellationToken)
    {
        if (offer.ChecksumFile is null)
            throw new InvalidOperationException("This release has no SHA-256 checksum file, so the installer was not downloaded.");
        if (!UpdateHttpPolicy.IsAllowedDownloadUrl(offer.Installer.DownloadUrl) || !UpdateHttpPolicy.IsAllowedDownloadUrl(offer.ChecksumFile.DownloadUrl))
            throw new InvalidOperationException("The release download address is not a GitHub HTTPS URL.");

        var checksumText = await GetHttpsStringAsync(offer.ChecksumFile.DownloadUrl, cancellationToken).ConfigureAwait(false);
        var expected = UpdatePolicy.FromChecksumFile(checksumText, offer.Installer.Name);
        if (expected is null)
            throw new InvalidOperationException("The published checksum file did not contain a SHA-256 for " + offer.Installer.Name + ".");
        var digest = UpdatePolicy.FromDigest(offer.Installer.Digest);
        if (digest is not null && !digest.Equals(expected, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("GitHub's digest and the published checksum file do not match.");

        AppPaths.TryApplyUpdatesAcl();
        Directory.CreateDirectory(AppPaths.UpdatesDir);
        var path = Path.Combine(AppPaths.UpdatesDir, Path.GetFileName(offer.Installer.Name));
        Cleanup(path);

        using var response = await GetHttpsAsync(offer.Installer.DownloadUrl, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var contentLength = response.Content.Headers.ContentLength;
        await using (var source = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false))
        await using (var target = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            await source.CopyToAsync(target, cancellationToken).ConfigureAwait(false);

        var downloaded = new FileInfo(path).Length;
        if (!UpdateDownloadPolicy.DownloadedSizeLooksSane(offer.Installer.Size, downloaded, contentLength))
        {
            Cleanup(path);
            throw new InvalidOperationException("The downloaded installer size did not match the release.");
        }

        var actual = await HashFileBytesAsync(path, cancellationToken).ConfigureAwait(false);
        if (!UpdatePolicy.HashMatches(expected, actual))
        {
            Cleanup(path);
            throw new InvalidOperationException("The downloaded installer's SHA-256 did not match the published one. It was deleted and not run.");
        }

        return path;
    }

    public static void LaunchSilent(string path)
    {
        if (!File.Exists(path) || !WinPath.IsUnder(path, AppPaths.UpdatesDir))
            throw new InvalidOperationException("The installer is not in the protected update folder.");
        var start = new ProcessStartInfo(path)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = AppPaths.UpdatesDir,
            Arguments = SilentInstallPlan.Arguments(AppPaths.UpdateSetupLog),
        };
        if (Process.Start(start) is null)
            throw new InvalidOperationException("The silent installer did not start.");
    }

    private static async Task<List<ReleaseInfo>> FetchReleasesAsync(UpdateStatus status, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, UpdatePolicy.ReleasesApi);
        if (!string.IsNullOrWhiteSpace(status.ETag))
            request.Headers.TryAddWithoutValidation("If-None-Match", status.ETag);

        using var response = await Http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        var remaining = Header(response, "X-RateLimit-Remaining");
        if (response.StatusCode == HttpStatusCode.TooManyRequests
            || (response.StatusCode == HttpStatusCode.Forbidden && (remaining is null or "0")))
        {
            status.RateLimitRetryAt = UpdateHttpPolicy.RateLimitRetryAt(Header(response, "Retry-After"), Header(response, "X-RateLimit-Reset"), DateTimeOffset.Now);
            SaveStatus(status);
            throw new InvalidOperationException("GitHub rate-limited the update check. The next try is after " + status.RateLimitRetryAt.Value.ToLocalTime().ToString("g") + ".");
        }

        if (UpdateHttpPolicy.IsNotModified((int)response.StatusCode))
        {
            var cached = LoadCache();
            if (string.IsNullOrWhiteSpace(cached))
                throw new InvalidOperationException("GitHub said the release list was unchanged, but no cached copy was stored.");
            return ReleaseParser.Parse(cached);
        }

        response.EnsureSuccessStatusCode();
        var json = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (response.Headers.ETag is EntityTagHeaderValue tag)
            status.ETag = tag.Tag;
        else if (response.Headers.TryGetValues("ETag", out var values))
            status.ETag = values.FirstOrDefault();
        SaveCache(json);
        SaveStatus(status);
        return ReleaseParser.Parse(json);
    }

    private static async Task<HttpResponseMessage> GetHttpsAsync(string url, CancellationToken cancellationToken)
    {
        var current = url;
        for (var hop = 0; hop <= UpdateHttpPolicy.MaxRedirects; hop++)
        {
            if (!UpdateHttpPolicy.IsAllowedDownloadUrl(current))
                throw new InvalidOperationException("Refusing a download that is not HTTPS on GitHub.");
            using var request = new HttpRequestMessage(HttpMethod.Get, current);
            request.Headers.Accept.Clear();
            request.Headers.Accept.ParseAdd("*/*");
            var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if ((int)response.StatusCode is >= 300 and < 400)
            {
                var location = response.Headers.Location;
                response.Dispose();
                if (location is null)
                    throw new InvalidOperationException("GitHub redirected without a Location header.");
                current = location.IsAbsoluteUri ? location.ToString() : new Uri(new Uri(current), location).ToString();
                continue;
            }

            var final = response.RequestMessage?.RequestUri?.ToString() ?? current;
            if (!UpdateHttpPolicy.IsAllowedDownloadUrl(final))
            {
                response.Dispose();
                throw new InvalidOperationException("The download finished on a host that is not GitHub HTTPS.");
            }

            return response;
        }

        throw new InvalidOperationException("The download redirected too many times.");
    }

    private static async Task<string> GetHttpsStringAsync(string url, CancellationToken cancellationToken)
    {
        using var response = await GetHttpsAsync(url, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
    }

    private static void ReconcileAfterRestart()
    {
        try
        {
            var marker = LoadInProgress();
            if (marker is null)
                return;
            var status = LoadStatus();
            if (AppVersion.TryParse(marker.Version, out var target) && ProductVersion.Current >= target)
            {
                status.LastResult = "Updated to " + ProductVersion.Display + ".";
                status.LastError = null;
                status.FailedVersion = null;
                status.FailedAttempts = 0;
                status.NextRetryAt = null;
                status.UpdateAvailable = false;
                status.LatestVersion = ProductVersion.Display;
                status.Deferred = false;
                status.DeferredVersion = null;
                status.DeferredReason = null;
                UpdateHistory.RecordRunningVersion(status, ProductVersion.Display, DateTimeOffset.Now);
                SaveStatus(status);
                Log.Info("Silent update finished: now running " + ProductVersion.Display + ".");
            }
            else if (!UpdateGuard.MarkerIsFresh(marker, DateTimeOffset.Now))
            {
                var version = string.IsNullOrWhiteSpace(marker.Version) ? "unknown" : marker.Version;
                var recorded = UpdateAttemptPolicy.RecordFailure(status.FailedVersion, status.FailedAttempts, version, DateTimeOffset.Now);
                status.FailedVersion = version;
                status.FailedAttempts = recorded.Failures;
                status.NextRetryAt = recorded.NextRetry;
                status.LastError = "The installer started but this PC is still on " + ProductVersion.Display + ".";
                status.LastResult = "The update to " + version + " did not finish.";
                SaveStatus(status);
                Log.Error(status.LastError);
            }

            if (!UpdateGuard.MarkerIsFresh(marker, DateTimeOffset.Now) || (AppVersion.TryParse(marker.Version, out var done) && ProductVersion.Current >= done))
            {
                Cleanup(marker.InstallerPath);
                ClearInProgress();
            }
        }
        catch (Exception ex)
        {
            Log.Error("Could not reconcile the last update. " + ex.Message);
        }
    }

    public static UpdateInProgress? LoadInProgress()
    {
        try
        {
            return File.Exists(AppPaths.UpdateInProgressFile)
                ? JsonSerializer.Deserialize<UpdateInProgress>(File.ReadAllText(AppPaths.UpdateInProgressFile))
                : null;
        }
        catch
        {
            return null;
        }
    }

    private static void WriteInProgress(UpdateInProgress marker)
    {
        Directory.CreateDirectory(AppPaths.UpdatesDir);
        File.WriteAllText(AppPaths.UpdateInProgressFile, JsonSerializer.Serialize(marker));
    }

    private static void ClearInProgress()
    {
        try { if (File.Exists(AppPaths.UpdateInProgressFile)) File.Delete(AppPaths.UpdateInProgressFile); } catch { }
    }

    private static void RecordCurrentVersion()
    {
        try
        {
            var status = LoadStatus();
            var before = status.LastUpdated;
            var beforeVersion = status.LastUpdatedVersion;
            UpdateHistory.RecordRunningVersion(status, ProductVersion.Display, DateTimeOffset.Now);
            if (status.LastUpdated != before || !string.Equals(status.LastUpdatedVersion, beforeVersion, StringComparison.OrdinalIgnoreCase))
                SaveStatus(status);
        }
        catch (Exception ex)
        {
            Log.Error("Could not record the last updated time. " + ex.Message);
        }
    }

    private static void FillSchedule(UpdateStatus status, UpdateSchedule schedule)
    {
        status.AutoUpdate = schedule.AutoUpdate;
        status.ScheduleMode = UpdateSchedule.FormatMode(schedule.Mode);
        status.IntervalMinutes = UpdateSchedule.ClampInterval(schedule.IntervalMinutes);
        status.DailyTime = UpdateSchedule.FormatTime(schedule.DailyTime);
        status.WeeklyDays = UpdateSchedule.FormatDays(schedule.WeeklyDays);
        status.WeeklyTime = UpdateSchedule.FormatTime(schedule.WeeklyTime);
        status.ScheduleSummary = schedule.Describe();
        status.NextCheck = schedule.NextCheck(status.LastCheck, DateTimeOffset.Now);
    }

    private static void FillGameState(UpdateStatus status, SetupIni settings)
    {
        try
        {
            var detection = GameActivityProbe.Detect(settings.CheckedExecutables);
            status.GameActive = detection.GameActive;
            status.GameReason = detection.Reason;
        }
        catch (Exception ex)
        {
            status.GameActive = false;
            status.GameReason = "Game detection failed: " + ex.Message;
        }
    }

    private static UpdateStatus LoadStatus()
    {
        try
        {
            if (File.Exists(AppPaths.UpdateStatusFile))
                return JsonSerializer.Deserialize<UpdateStatus>(File.ReadAllText(AppPaths.UpdateStatusFile)) ?? new UpdateStatus();
        }
        catch
        {
            // A missing or half-written status file only affects the next check.
        }

        return new UpdateStatus { CurrentVersion = ProductVersion.Display };
    }

    private static void SaveStatus(UpdateStatus status)
    {
        try
        {
            Directory.CreateDirectory(AppPaths.UpdatesDir);
            File.WriteAllText(AppPaths.UpdateStatusFile, JsonSerializer.Serialize(status, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch (Exception ex)
        {
            Log.Error("Could not write update status. " + ex.Message);
        }
    }

    private static string? LoadCache()
    {
        try { return File.Exists(AppPaths.UpdateCacheFile) ? File.ReadAllText(AppPaths.UpdateCacheFile) : null; }
        catch { return null; }
    }

    private static void SaveCache(string json)
    {
        try
        {
            Directory.CreateDirectory(AppPaths.UpdatesDir);
            File.WriteAllText(AppPaths.UpdateCacheFile, json);
        }
        catch (Exception ex)
        {
            Log.Error("Could not cache the GitHub release list. " + ex.Message);
        }
    }

    private static void Cleanup(string? path)
    {
        try
        {
            if (!string.IsNullOrWhiteSpace(path) && File.Exists(path))
                File.Delete(path);
        }
        catch
        {
            // The installer may still be running.
        }
    }

    private static async Task<string> HashFileAsync(string path, CancellationToken cancellationToken) =>
        Convert.ToHexString(await HashFileBytesAsync(path, cancellationToken).ConfigureAwait(false)).ToLowerInvariant();

    private static async Task<byte[]> HashFileBytesAsync(string path, CancellationToken cancellationToken)
    {
        await using var stream = File.OpenRead(path);
        return await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
    }

    private static string? Header(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues(name, out var values) ? values.FirstOrDefault()
        : response.Content.Headers.TryGetValues(name, out var content) ? content.FirstOrDefault()
        : null;
}
