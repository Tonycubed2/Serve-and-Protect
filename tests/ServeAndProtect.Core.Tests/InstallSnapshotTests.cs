using ServeAndProtect.Core;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class InstallSnapshotTests
{
    private static SnapshotCandidate Candidate(
        string path,
        bool signed = true,
        bool motw = false,
        bool seen = true,
        bool trusted = false,
        bool byUs = false,
        bool self = false) =>
        new(path, null, signed ? "Contoso" : null, signed, motw, trusted, seen, byUs, self);

    [Theory]
    [InlineData(@"C:\Windows\System32\msiexec.exe", SnapshotTrigger.WindowsInstaller)]
    [InlineData(@"C:\Users\tony\Downloads\GameSetup.exe", SnapshotTrigger.InstallerName)]
    [InlineData(@"D:\Mods\Vortex-Installer-1.2.exe", SnapshotTrigger.InstallerName)]
    [InlineData(@"C:\Program Files\Foo\unins000.exe", SnapshotTrigger.InstallerName)]
    public void Installers_always_get_a_snapshot(string path, SnapshotTrigger expected)
    {
        Assert.Equal(expected, SnapshotPolicy.Decide(Candidate(path)).Trigger);
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\notepad.exe")]
    [InlineData(@"C:\Windows\System32\svchost.exe")]
    [InlineData(@"C:\Windows\WinSxS\amd64_x\TiWorker.exe")]
    [InlineData(@"C:\Program Files\WindowsApps\Microsoft.Photos\Photos.exe")]
    public void Windows_components_are_skipped_even_when_unsigned_or_new(string path)
    {
        Assert.False(SnapshotPolicy.Decide(Candidate(path, signed: false, seen: false)).Snapshot);
    }

    [Theory]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1\MsMpEng.exe")]
    [InlineData(@"C:\Program Files\Windows Defender\MpCmdRun.exe")]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1\MpCmdRun.exe")]
    public void Defender_is_skipped(string path)
    {
        Assert.False(SnapshotPolicy.Decide(Candidate(path, signed: false, motw: true, seen: false)).Snapshot);
    }

    [Fact]
    public void Serve_and_Protect_and_commands_it_runs_are_skipped()
    {
        Assert.False(SnapshotPolicy.Decide(Candidate(@"C:\dllmaker\ServeAndProtect\publish\ServeAndProtect.exe", self: true, signed: false, seen: false)).Snapshot);
        Assert.False(SnapshotPolicy.Decide(Candidate(@"C:\Tools\setup.exe", byUs: true)).Snapshot);
    }

    [Fact]
    public void Windows_Temp_is_not_treated_as_Windows()
    {
        Assert.Equal(SnapshotTrigger.Unsigned, SnapshotPolicy.Decide(Candidate(@"C:\Windows\Temp\x7.exe", signed: false)).Trigger);
        Assert.False(SnapshotPolicy.IsWindowsFolder(@"C:\Windows\Temp\x7.exe"));
        Assert.True(SnapshotPolicy.IsWindowsFolder(@"C:\Windows\System32\cmd.exe"));
    }

    [Fact]
    public void Downloaded_unsigned_and_new_programs_get_a_snapshot()
    {
        Assert.Equal(SnapshotTrigger.DownloadedFromInternet, SnapshotPolicy.Decide(Candidate(@"C:\Users\t\Downloads\tool.exe", motw: true)).Trigger);
        Assert.Equal(SnapshotTrigger.Unsigned, SnapshotPolicy.Decide(Candidate(@"C:\Games\Mod\loader.exe", signed: false)).Trigger);
        Assert.Equal(SnapshotTrigger.NewProgram, SnapshotPolicy.Decide(Candidate(@"C:\Program Files\New\app.exe", seen: false)).Trigger);
        Assert.Equal(SnapshotTrigger.UpdaterName, SnapshotPolicy.Decide(Candidate(@"C:\Program Files\New\AppUpdate.exe", seen: false)).Trigger);
    }

    [Fact]
    public void Signed_programs_seen_before_or_trusted_are_not_snapshotted()
    {
        Assert.False(SnapshotPolicy.Decide(Candidate(@"C:\Program Files\Google\Chrome\Application\chrome.exe")).Snapshot);
        Assert.False(SnapshotPolicy.Decide(Candidate(@"C:\Program Files (x86)\Google\Update\GoogleUpdate.exe")).Snapshot);
        Assert.False(SnapshotPolicy.Decide(Candidate(@"C:\Program Files\App\app.exe", seen: false, trusted: true)).Snapshot);
    }

    [Fact]
    public void Volumes_are_the_system_drive_and_the_program_drive_when_fixed()
    {
        static bool Fixed(string root) => root is "C:\\" or "D:\\";
        Assert.Equal(new[] { "C:\\", "D:\\" }, SnapshotPolicy.VolumesFor(@"d:\Games\setup.exe", @"C:\Windows\system32", Fixed));
        Assert.Equal(new[] { "C:\\" }, SnapshotPolicy.VolumesFor(@"C:\Users\t\setup.exe", @"C:\Windows\system32", Fixed));
        Assert.Equal(new[] { "C:\\" }, SnapshotPolicy.VolumesFor(@"E:\usb\setup.exe", @"C:\Windows\system32", Fixed));
        Assert.Equal(new[] { "C:\\" }, SnapshotPolicy.VolumesFor(@"\\nas\share\setup.exe", @"C:\Windows\system32", Fixed));
    }

    [Fact]
    public void A_burst_of_installer_processes_shares_one_snapshot_for_ten_minutes()
    {
        var now = new DateTimeOffset(2026, 12, 5, 3, 0, 0, TimeSpan.FromHours(-5));
        var ours = new[]
        {
            new AppSnapshot { Id = "{1}", Volume = "C:\\", CreatedAt = now.AddMinutes(-4) },
            new AppSnapshot { Id = "{2}", Volume = "C:\\", CreatedAt = now.AddMinutes(-30) },
            new AppSnapshot { Id = "{3}", Volume = "D:\\", CreatedAt = now.AddMinutes(-11) },
        };
        Assert.Equal("{1}", SnapshotPolicy.Reusable(ours, "C:\\", now)?.Id);
        Assert.Null(SnapshotPolicy.Reusable(ours, "D:\\", now));
        Assert.Null(SnapshotPolicy.Reusable(ours, "C:\\", now.AddMinutes(7)));
        Assert.Equal(TimeSpan.FromMinutes(10), SnapshotPolicy.MinimumInterval);
        Assert.Equal(TimeSpan.FromSeconds(10), SnapshotPolicy.SuspendCap);
    }

    [Fact]
    public void Retention_keeps_14_days_or_newest_20_whichever_is_fewer()
    {
        var now = new DateTimeOffset(2026, 12, 5, 3, 0, 0, TimeSpan.Zero);
        var daily = Enumerable.Range(0, 30).Select(day => new AppSnapshot { Id = "d" + day, CreatedAt = now.AddDays(-day) }).ToList();
        var deleted = SnapshotRetention.SelectForDeletion(daily, now, 14, 20).Select(item => item.Id).ToHashSet();
        Assert.Equal(15, deleted.Count);
        Assert.DoesNotContain("d14", deleted);
        Assert.Contains("d15", deleted);

        var burst = Enumerable.Range(0, 30).Select(hour => new AppSnapshot { Id = "h" + hour, CreatedAt = now.AddHours(-hour) }).ToList();
        var trimmed = SnapshotRetention.SelectForDeletion(burst, now, 14, 20).Select(item => item.Id).ToList();
        Assert.Equal(10, trimmed.Count);
        Assert.Contains("h20", trimmed);
        Assert.DoesNotContain("h19", trimmed);
        Assert.Empty(SnapshotRetention.SelectForDeletion(Array.Empty<AppSnapshot>(), now, 14, 20));
    }

    [Fact]
    public void Shadow_storage_is_raised_to_ten_percent_only_when_below_five()
    {
        const ulong volume = 1_000_000_000_000;
        Assert.True(ShadowStorageRule.NeedsResize(volume / 50, volume));
        Assert.False(ShadowStorageRule.NeedsResize(volume / 10, volume));
        Assert.False(ShadowStorageRule.NeedsResize(ulong.MaxValue, volume));
        Assert.Equal(new[] { "resize", "shadowstorage", "/for=C:", "/on=C:", "/maxsize=10%" }, ShadowStorageRule.ResizeArguments(@"c:\"));
        Assert.Throws<ArgumentException>(() => ShadowStorageRule.ResizeArguments(@"\\nas\x"));
    }

    [Fact]
    public void Shadow_ids_must_be_braced_guids()
    {
        Assert.True(SnapshotPolicy.IsSafeShadowId("{6C9A5A1E-7B39-4B5C-9E57-2B1B9E0A1F00}"));
        Assert.False(SnapshotPolicy.IsSafeShadowId("{x' OR 1=1}"));
        Assert.False(SnapshotPolicy.IsSafeShadowId("6C9A5A1E-7B39-4B5C-9E57-2B1B9E0A1F00"));
        Assert.False(SnapshotPolicy.IsSafeShadowId(null));
    }

    [Fact]
    public void Paths_map_into_the_snapshot_for_their_drive()
    {
        var document = new InstallJournalDocument
        {
            Snapshots =
            {
                new JournalSnapshot { Volume = "C:\\", DeviceObject = @"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7" },
                new JournalSnapshot { Volume = "D:\\", DeviceObject = @"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy8" },
            },
        };
        Assert.Equal(@"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\Program Files\App\a.dll",
            ShadowPath.Map(document.SnapshotDeviceFor(@"C:\Program Files\App\a.dll"), @"C:\Program Files\App\a.dll"));
        Assert.Equal(@"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy8\Games\x.exe",
            ShadowPath.Map(document.SnapshotDeviceFor(@"d:\Games\x.exe"), @"d:\Games\x.exe"));
        Assert.Null(document.SnapshotDeviceFor(@"E:\x.exe"));
        Assert.Null(document.SnapshotDeviceFor(@"\\nas\x.exe"));
    }

    [Fact]
    public void Restore_plan_uses_the_snapshot_to_tell_replaced_added_and_deleted_apart()
    {
        const string device = @"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7";
        var document = new InstallJournalDocument
        {
            Id = "20261205-030000-42",
            Snapshots = { new JournalSnapshot { Volume = "C:\\", DeviceObject = device } },
            Files =
            {
                new FileChangeRecord { Kind = "Changed", Path = @"C:\App\core.dll" },
                new FileChangeRecord { Kind = "Created", Path = @"C:\App\new.dll" },
                new FileChangeRecord { Kind = "Deleted", Path = @"C:\App\old.dll" },
                new FileChangeRecord { Kind = "Deleted", Path = @"C:\App\app.exe" },
                new FileChangeRecord { Kind = "Created", Path = @"C:\App\app.exe" },
                new FileChangeRecord { Kind = "Renamed", Path = @"C:\App\b.dll", OldPath = @"C:\App\a.dll" },
                new FileChangeRecord { Kind = "Created", Path = @"C:\ProgramData\ServeAndProtect\logs\x.log" },
                new FileChangeRecord { Kind = "Created", Path = @"C:\App\temp.tmp" },
                new FileChangeRecord { Kind = "Deleted", Path = @"C:\App\temp.tmp" },
            },
        };
        var before = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            device + @"\App\core.dll", device + @"\App\old.dll", device + @"\App\app.exe", device + @"\App\a.dll",
        };
        var now = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            @"C:\App\core.dll", @"C:\App\new.dll", @"C:\App\app.exe", @"C:\App\b.dll",
        };
        var steps = InstallRestorePlanner.Plan(document, path => document.SnapshotDeviceFor(path), path => before.Contains(path) || now.Contains(path), @"C:\ProgramData\ServeAndProtect\backups\20261205-030000-42\replaced");
        var byTarget = steps.ToDictionary(step => step.Target, StringComparer.OrdinalIgnoreCase);

        Assert.Equal(FileOutcome.Replaced, byTarget[@"C:\App\core.dll"].Outcome);
        Assert.Equal(device + @"\App\core.dll", byTarget[@"C:\App\core.dll"].OriginalInSnapshot);
        Assert.Equal(FileOutcome.Added, byTarget[@"C:\App\new.dll"].Outcome);
        Assert.Equal(RestoreStepKind.DeleteAdded, byTarget[@"C:\App\new.dll"].Kind);
        Assert.Equal(FileOutcome.Deleted, byTarget[@"C:\App\old.dll"].Outcome);
        Assert.Equal(FileOutcome.Replaced, byTarget[@"C:\App\app.exe"].Outcome);
        Assert.Equal(FileOutcome.Deleted, byTarget[@"C:\App\a.dll"].Outcome);
        Assert.Equal(FileOutcome.Added, byTarget[@"C:\App\b.dll"].Outcome);
        Assert.False(byTarget.ContainsKey(@"C:\ProgramData\ServeAndProtect\logs\x.log"));
        Assert.False(byTarget.ContainsKey(@"C:\App\temp.tmp"));
        Assert.Equal(@"C:\ProgramData\ServeAndProtect\backups\20261205-030000-42\replaced\C\App\core.dll", byTarget[@"C:\App\core.dll"].SaveCurrentTo);
    }

    [Fact]
    public void Without_a_snapshot_created_files_count_as_added_and_originals_are_unavailable()
    {
        var document = new InstallJournalDocument
        {
            Files =
            {
                new FileChangeRecord { Kind = "Created", Path = @"D:\Game\mod.dll" },
                new FileChangeRecord { Kind = "Changed", Path = @"D:\Game\game.exe" },
            },
        };
        var steps = InstallRestorePlanner.Plan(document, _ => null, _ => true, @"C:\b\replaced");
        Assert.Equal(RestoreStepKind.DeleteAdded, steps.Single(step => step.Target.EndsWith("mod.dll")).Kind);
        var changed = steps.Single(step => step.Target.EndsWith("game.exe"));
        Assert.Equal(FileOutcome.Replaced, changed.Outcome);
        Assert.Null(changed.OriginalInSnapshot);
    }

    [Fact]
    public void Session_counts_for_the_install_list()
    {
        var document = new InstallJournalDocument
        {
            Files =
            {
                new FileChangeRecord { Kind = "Changed", Path = @"C:\App\a.dll" },
                new FileChangeRecord { Kind = "Changed", Path = @"C:\App\a.dll" },
                new FileChangeRecord { Kind = "Created", Path = @"C:\App\b.dll" },
                new FileChangeRecord { Kind = "Deleted", Path = @"C:\App\c.dll" },
                new FileChangeRecord { Kind = "Created", Path = @"C:\App\t.tmp" },
                new FileChangeRecord { Kind = "Deleted", Path = @"C:\App\t.tmp" },
            },
        };
        Assert.Equal((1, 1, 1), InstallRestorePlanner.Counts(document));
    }

    [Fact]
    public void Snapshot_settings_round_trip_through_settings_ini()
    {
        var defaults = SetupIni.FromIni("");
        Assert.True(defaults.SnapshotsEnabled);
        Assert.Equal(14, defaults.SnapshotRetentionDays);
        Assert.Equal(20, defaults.SnapshotMaxCount);

        var ini = new SetupIni { SnapshotsEnabled = false, SnapshotRetentionDays = 7, SnapshotMaxCount = 5 }.ToIni();
        Assert.Contains("[snapshots]", ini);
        Assert.Contains("enabled=false", ini);
        Assert.Contains("retention_days=7", ini);
        Assert.Contains("max_count=5", ini);
        var back = SetupIni.FromIni(ini);
        Assert.Equal(new SnapshotSettings(false, 7, 5), back.Snapshots);
        Assert.Equal(200, SetupIni.FromIni("[snapshots]\nmax_count=9999").Snapshots.MaxCount);
    }

    [Theory]
    [InlineData(@"C:\ProgramData\Vendor\agent.exe", true)]
    [InlineData(@"C:\Users\t\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk", true)]
    [InlineData(@"C:\Users\t\AppData\Local\Vendor\plugin.dll", true)]
    [InlineData(@"C:\Users\t\AppData\Local\Google\Chrome\User Data\Default\Cache\f_000123", false)]
    [InlineData(@"C:\ProgramData\ServeAndProtect\backups\x.dll", false)]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Scans\mpcache.dll", false)]
    public void Journal_watchers_record_program_like_files_only(string path, bool expected)
    {
        Assert.Equal(expected, JournalWatchRule.Record(path));
    }

    [Fact]
    public void Missing_snapshot_message_explains_space()
    {
        var text = SnapshotMessages.Missing("C:\\");
        Assert.Contains("runs out of space", text);
        Assert.Contains("C:\\", text);
        Assert.Contains("none yet", SnapshotMessages.Summary(0, null));
        Assert.Contains("3 kept", SnapshotMessages.Summary(3, new DateTimeOffset(2026, 12, 5, 3, 0, 0, TimeSpan.Zero)));
    }
}
