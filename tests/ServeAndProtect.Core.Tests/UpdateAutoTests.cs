using System.Security.Cryptography;
using System.Text;
using ServeAndProtect.Core;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class UpdateAutoTests
{
    private static ReleaseInfo Release(string tag, bool pre, bool draft, params (string Name, string Url, long Size)[] assets) =>
        new(tag, tag, "notes", pre, draft, DateTimeOffset.Now,
            assets.Select(asset => new ReleaseAsset(asset.Name, asset.Url, asset.Size, null)).ToList(), "");

    private static (string Name, string Url, long Size) Setup(string version, long size = 5_000_000) =>
        ("ServeAndProtect-Setup-" + version + ".exe",
            "https://github.com/Tonycubed2/Serve-and-Protect/releases/download/v" + version + "/ServeAndProtect-Setup-" + version + ".exe",
            size);

    private static (string Name, string Url, long Size) ShaFile(string version) =>
        ("ServeAndProtect-Setup-" + version + ".exe.sha256",
            "https://github.com/Tonycubed2/Serve-and-Protect/releases/download/v" + version + "/ServeAndProtect-Setup-" + version + ".exe.sha256",
            100);

    private static (string Name, string Url, long Size) Sums(string version) =>
        ("SHA256SUMS.txt",
            "https://github.com/Tonycubed2/Serve-and-Protect/releases/download/v" + version + "/SHA256SUMS.txt",
            200);

    [Theory]
    [InlineData("0.5.13", "0.5.12", 1)]
    [InlineData("v0.5.12", "0.5.12", 0)]
    [InlineData("0.5.9", "0.5.12", -1)]
    [InlineData("0.5.12", "0.5.12-beta", 1)]
    public void Versions_compare_and_never_treat_an_older_build_as_newer(string left, string right, int sign)
    {
        Assert.True(AppVersion.TryParse(left, out var a));
        Assert.True(AppVersion.TryParse(right, out var b));
        Assert.Equal(sign, Math.Sign(a.CompareTo(b)));
        if (sign <= 0)
            Assert.False(a > b);
    }

    [Fact]
    public void Newest_includes_prereleases_and_skips_drafts_empty_tags_and_downgrades()
    {
        var releases = new[]
        {
            Release("v0.5.13", true, false, Setup("0.5.13"), ShaFile("0.5.13")),
            Release("v0.5.12", true, false, Setup("0.5.12"), Sums("0.5.12")),
            Release("v0.5.5", true, false),
            Release("v0.5.14", true, true, Setup("0.5.14"), ShaFile("0.5.14")),
            Release("v0.5.11", true, false, Setup("0.5.11"), ShaFile("0.5.11")),
            Release("v0.6.0", false, false, ("ServeAndProtect-0.6.0-win-x64.zip", "https://github.com/Tonycubed2/Serve-and-Protect/releases/download/v0.6.0/ServeAndProtect-0.6.0-win-x64.zip", 4_000_000)),
        };

        var offer = UpdatePolicy.Newest(AppVersion.Parse("0.5.12"), releases, includePrereleases: true);
        Assert.NotNull(offer);
        Assert.Equal("0.5.13", offer!.Version.ToString());
        Assert.Equal("ServeAndProtect-Setup-0.5.13.exe.sha256", offer.ChecksumFile!.Name);

        Assert.Null(UpdatePolicy.Newest(AppVersion.Parse("0.5.13"), releases, true));
        Assert.Null(UpdatePolicy.Newest(AppVersion.Parse("0.5.12"), releases, includePrereleases: false));
        Assert.Null(UpdatePolicy.Newest(AppVersion.Parse("0.5.4"), new[] { Release("v0.5.5", true, false) }, true));
    }

    [Fact]
    public void Newest_skips_an_installer_without_a_published_checksum()
    {
        var releases = new[]
        {
            Release("v0.5.20", true, false, Setup("0.5.20")),
            Release("v0.5.13", true, false, Setup("0.5.13"), Sums("0.5.13")),
        };
        var offer = UpdatePolicy.Newest(AppVersion.Parse("0.5.12"), releases, true);
        Assert.Equal("0.5.13", offer!.Version.ToString());
        Assert.Equal("SHA256SUMS.txt", offer.ChecksumFile!.Name);
    }

    [Fact]
    public void Parser_reads_prereleases_and_an_assetless_tag_payload()
    {
        const string json = """
            [
              {"tag_name":"v0.5.13","name":"Serve and Protect 0.5.13","body":"notes","prerelease":true,"draft":false,"html_url":"https://github.com/Tonycubed2/Serve-and-Protect/releases/tag/v0.5.13","assets":[
                {"name":"ServeAndProtect-Setup-0.5.13.exe","browser_download_url":"https://github.com/Tonycubed2/Serve-and-Protect/releases/download/v0.5.13/ServeAndProtect-Setup-0.5.13.exe","size":5175393,"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
                {"name":"SHA256SUMS.txt","browser_download_url":"https://github.com/Tonycubed2/Serve-and-Protect/releases/download/v0.5.13/SHA256SUMS.txt","size":202}
              ]},
              {"tag_name":"v0.5.5","name":"v0.5.5","body":"","prerelease":true,"draft":false,"assets":[]},
              {"tag_name":"v0.5.14","name":"draft","body":"","prerelease":false,"draft":true,"assets":[
                {"name":"ServeAndProtect-Setup-0.5.14.exe","browser_download_url":"https://github.com/Tonycubed2/Serve-and-Protect/releases/download/v0.5.14/ServeAndProtect-Setup-0.5.14.exe","size":5175393}
              ]}
            ]
            """;
        var releases = ReleaseParser.Parse(json);
        Assert.Equal(3, releases.Count);
        Assert.True(releases[0].Prerelease);
        Assert.Empty(releases[1].Assets);
        Assert.True(releases[2].Draft);
        var offer = UpdatePolicy.Newest(AppVersion.Parse("0.5.12"), releases, true);
        Assert.Equal("0.5.13", offer!.Version.ToString());
        Assert.Equal("SHA256SUMS.txt", offer.ChecksumFile!.Name);
    }

    [Fact]
    public void Checksums_parse_and_verify_pass_and_mismatch()
    {
        var payload = Encoding.UTF8.GetBytes("installer-bytes");
        var hash = SHA256.HashData(payload);
        var hex = Convert.ToHexString(hash).ToLowerInvariant();
        Assert.Equal(hex, UpdatePolicy.FromChecksumFile(hex + "  ServeAndProtect-Setup-0.5.13.exe\n" + new string('c', 64) + " *other.zip", "ServeAndProtect-Setup-0.5.13.exe"));
        Assert.Equal(hex, UpdatePolicy.FromChecksumFile(hex + "\n", "anything.exe"));
        Assert.Equal(hex, UpdatePolicy.FromChecksumFile(hex + " *ServeAndProtect-Setup-0.5.13.exe", "ServeAndProtect-Setup-0.5.13.exe"));
        Assert.Null(UpdatePolicy.FromChecksumFile("not-a-hash", "ServeAndProtect-Setup-0.5.13.exe"));
        Assert.True(UpdatePolicy.HashMatches(hex, hash));
        Assert.False(UpdatePolicy.HashMatches(new string('b', 64), hash));
        Assert.Equal(hex, UpdatePolicy.FromDigest("sha256:" + hex.ToUpperInvariant()));
        Assert.Null(UpdatePolicy.FromDigest("sha256:short"));
    }

    [Fact]
    public void Download_urls_must_be_https_on_github_hosts()
    {
        Assert.True(UpdateHttpPolicy.IsAllowedDownloadUrl("https://github.com/Tonycubed2/Serve-and-Protect/releases/download/v0.5.13/ServeAndProtect-Setup-0.5.13.exe"));
        Assert.True(UpdateHttpPolicy.IsAllowedDownloadUrl("https://objects.githubusercontent.com/github-production-release-asset/1"));
        Assert.True(UpdateHttpPolicy.IsAllowedDownloadUrl("https://release-assets.githubusercontent.com/github-production-release-asset/1"));
        Assert.True(UpdateHttpPolicy.IsAllowedDownloadUrl("https://api.github.com/repos/Tonycubed2/Serve-and-Protect/releases"));
        Assert.False(UpdateHttpPolicy.IsAllowedDownloadUrl("http://github.com/Tonycubed2/Serve-and-Protect/releases/download/v0.5.13/ServeAndProtect-Setup-0.5.13.exe"));
        Assert.False(UpdateHttpPolicy.IsAllowedDownloadUrl("https://evil.example/ServeAndProtect-Setup-0.5.13.exe"));
        Assert.False(UpdateHttpPolicy.IsAllowedDownloadUrl("https://github.com.evil.example/file.exe"));
        Assert.False(UpdateHttpPolicy.IsAllowedDownloadUrl("not a url"));
    }

    [Fact]
    public void Size_etag_rate_limit_and_hourly_due_are_handled()
    {
        Assert.True(UpdateDownloadPolicy.DeclaredSizeLooksSane(5_175_393));
        Assert.False(UpdateDownloadPolicy.DeclaredSizeLooksSane(12));
        Assert.False(UpdateDownloadPolicy.DeclaredSizeLooksSane(90_000_000));
        Assert.True(UpdateDownloadPolicy.DownloadedSizeLooksSane(5_175_393, 5_175_393, 5_175_393));
        Assert.False(UpdateDownloadPolicy.DownloadedSizeLooksSane(5_175_393, 5_000_000, 5_175_393));
        Assert.False(UpdateDownloadPolicy.DownloadedSizeLooksSane(5_175_393, 5_175_393, 12));

        Assert.True(UpdateHttpPolicy.IsNotModified(304));
        Assert.True(UpdateHttpPolicy.ShouldUseCachedBody(304, "\"abc\"", "\"abc\"", "[]"));
        Assert.False(UpdateHttpPolicy.ShouldUseCachedBody(200, "\"abc\"", "\"abc\"", "[]"));
        Assert.False(UpdateHttpPolicy.ShouldUseCachedBody(304, "\"abc\"", "\"abc\"", null));

        var now = DateTimeOffset.Parse("2026-12-22T03:00:00Z");
        Assert.Equal(now.AddSeconds(30), UpdateHttpPolicy.RateLimitRetryAt("30", null, now));
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1_800_000_000), UpdateHttpPolicy.RateLimitRetryAt(null, "1800000000", DateTimeOffset.FromUnixTimeSeconds(1_700_000_000)));
        Assert.True(UpdateHttpPolicy.WaitingOnRateLimit(now.AddMinutes(10), now));
        Assert.False(UpdateHttpPolicy.WaitingOnRateLimit(now.AddMinutes(-1), now));

        Assert.True(UpdatePolicy.DueForHourlyCheck(null, now));
        Assert.False(UpdatePolicy.DueForHourlyCheck(now.AddMinutes(-10), now));
        Assert.True(UpdatePolicy.DueForHourlyCheck(now.AddMinutes(-61), now));
        Assert.Equal(TimeSpan.FromHours(1), UpdatePolicy.HourlyInterval);
        Assert.Contains("/releases?per_page=30", UpdatePolicy.ReleasesApi, StringComparison.Ordinal);
        Assert.DoesNotContain("/releases/latest", UpdatePolicy.ReleasesApi, StringComparison.Ordinal);
    }

    [Fact]
    public void Failed_versions_back_off_and_stop_after_repeated_failures()
    {
        var now = DateTimeOffset.Parse("2026-12-22T03:00:00Z");
        Assert.Equal(TimeSpan.FromHours(1), UpdateAttemptPolicy.BackoffAfter(1));
        Assert.Equal(TimeSpan.FromHours(2), UpdateAttemptPolicy.BackoffAfter(2));
        Assert.Equal(TimeSpan.FromHours(4), UpdateAttemptPolicy.BackoffAfter(3));
        Assert.Equal(TimeSpan.FromHours(24), UpdateAttemptPolicy.BackoffAfter(8));

        Assert.True(UpdateAttemptPolicy.ShouldRetry(null, 0, null, "0.5.13", now, force: false));
        Assert.False(UpdateAttemptPolicy.ShouldRetry("0.5.13", 1, now.AddHours(1), "0.5.13", now, force: false));
        Assert.True(UpdateAttemptPolicy.ShouldRetry("0.5.13", 1, now.AddHours(1), "0.5.13", now, force: true));
        Assert.True(UpdateAttemptPolicy.ShouldRetry("0.5.13", 1, now.AddMinutes(-1), "0.5.13", now, force: false));
        Assert.True(UpdateAttemptPolicy.ShouldRetry("0.5.13", 2, now.AddHours(2), "0.5.14", now, force: false));
        Assert.False(UpdateAttemptPolicy.ShouldRetry("0.5.13", UpdateAttemptPolicy.MaxFailuresPerVersion, now.AddDays(-1), "0.5.13", now, force: false));

        var recorded = UpdateAttemptPolicy.RecordFailure("0.5.13", 1, "0.5.13", now);
        Assert.Equal(2, recorded.Failures);
        Assert.Equal(now.AddHours(2), recorded.NextRetry);
        var other = UpdateAttemptPolicy.RecordFailure("0.5.13", 4, "0.5.14", now);
        Assert.Equal(1, other.Failures);
    }

    [Fact]
    public void Silent_install_plan_is_quiet_and_names_the_setup_exe()
    {
        var args = SilentInstallPlan.Arguments(@"C:\ProgramData\ServeAndProtect\updates\setup.log");
        Assert.True(SilentInstallPlan.ArgumentsAreSilent(args));
        Assert.Contains("/VERYSILENT", args, StringComparison.Ordinal);
        Assert.Contains("/SUPPRESSMSGBOXES", args, StringComparison.Ordinal);
        Assert.Contains("/NORESTART", args, StringComparison.Ordinal);
        Assert.Contains("/LOG=", args, StringComparison.Ordinal);
        Assert.DoesNotContain("runas", args, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("ServeAndProtect-Setup-0.5.13.exe", SilentInstallPlan.InstallerFileName("v0.5.13"));
        Assert.Contains("(A;OICI;FA;;;SY)", DataFolderAcl.UpdatesSddl, StringComparison.Ordinal);
        Assert.Contains("(A;OICI;GR;;;AU)", DataFolderAcl.UpdatesSddl, StringComparison.Ordinal);
        Assert.DoesNotContain("0x1301bf;;;AU", DataFolderAcl.UpdatesSddl, StringComparison.Ordinal);
    }

    [Fact]
    public void Own_updater_is_recognised_only_while_the_marker_is_fresh()
    {
        var now = DateTimeOffset.Parse("2026-12-22T03:00:00Z");
        var marker = new UpdateInProgress
        {
            InstallerPath = @"C:\ProgramData\ServeAndProtect\updates\ServeAndProtect-Setup-0.5.13.exe",
            Sha256 = new string('a', 64),
            Version = "0.5.13",
            StartedAt = now.AddMinutes(-2),
        };
        Assert.True(UpdateGuard.IsOwnUpdater(marker.InstallerPath, marker, now, @"C:\ProgramData\ServeAndProtect\updates"));
        Assert.False(UpdateGuard.IsOwnUpdater(@"C:\Users\x\Downloads\ServeAndProtect-Setup-0.5.13.exe", marker, now, @"C:\ProgramData\ServeAndProtect\updates"));
        Assert.False(UpdateGuard.IsOwnUpdater(marker.InstallerPath, marker, now.AddMinutes(30), @"C:\ProgramData\ServeAndProtect\updates"));
        Assert.False(UpdateGuard.MarkerIsFresh(null, now));
    }

    [Fact]
    public void Settings_default_to_hourly_auto_update()
    {
        var ini = new SetupIni();
        Assert.True(ini.AutoUpdate);
        Assert.Contains("auto_update=true", ini.ToIni(), StringComparison.Ordinal);
        var loaded = SetupIni.FromIni("[updates]\nauto_update=false\n");
        Assert.False(loaded.AutoUpdate);
        var migrated = SettingsMigrator.Migrate("[meta]\nschema=2\n[updates]\ncheck_daily=true\ninclude_prereleases=true\n");
        Assert.Equal(4, migrated.ToVersion);
        Assert.True(SetupIni.FromIni(migrated.Text).AutoUpdate);
        Assert.Equal("interval", SetupIni.FromIni(migrated.Text).UpdateScheduleMode);
        Assert.Equal(60, SetupIni.FromIni(migrated.Text).UpdateIntervalMinutes);
    }
}
