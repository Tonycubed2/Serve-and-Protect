using System.Text.Json;
using ServeAndProtect.Core;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class UpdateScheduleAndGameTests
{
    private static DateTimeOffset Local(int year, int month, int day, int hour, int minute)
    {
        var local = new DateTime(year, month, day, hour, minute, 0, DateTimeKind.Unspecified);
        return new DateTimeOffset(local, TimeZoneInfo.Local.GetUtcOffset(local));
    }

    [Fact]
    public void Last_updated_timestamp_is_recorded_once_per_version_and_survives_json()
    {
        var first = DateTimeOffset.Parse("2026-12-22T04:00:00Z");
        var later = first.AddHours(3);
        var status = new UpdateStatus { CurrentVersion = "0.5.13" };
        UpdateHistory.RecordRunningVersion(status, "0.5.14", first);
        Assert.Equal(first, status.LastUpdated);
        Assert.Equal("0.5.14", status.LastUpdatedVersion);

        UpdateHistory.RecordRunningVersion(status, "0.5.14", later);
        Assert.Equal(first, status.LastUpdated);

        var json = JsonSerializer.Serialize(status);
        var loaded = JsonSerializer.Deserialize<UpdateStatus>(json);
        Assert.NotNull(loaded);
        Assert.Equal(first, loaded!.LastUpdated);
        Assert.Equal("0.5.14", loaded.LastUpdatedVersion);

        UpdateHistory.RecordRunningVersion(loaded, "0.5.15", later);
        Assert.Equal(later, loaded.LastUpdated);
        Assert.Equal("0.5.15", loaded.LastUpdatedVersion);
        Assert.Contains("Last updated:", loaded.Summary(), StringComparison.Ordinal);
    }

    [Fact]
    public void Interval_schedule_defaults_to_sixty_minutes_and_computes_the_next_check()
    {
        var schedule = new UpdateSchedule();
        Assert.True(schedule.AutoUpdate);
        Assert.Equal(UpdateScheduleMode.Interval, schedule.Mode);
        Assert.Equal(60, schedule.IntervalMinutes);
        Assert.Equal(TimeSpan.FromHours(1), schedule.Interval);

        var now = DateTimeOffset.Parse("2026-12-22T10:00:00Z");
        Assert.True(schedule.IsDue(null, now));
        Assert.Equal(now, schedule.NextCheck(null, now));
        Assert.False(schedule.IsDue(now.AddMinutes(-10), now));
        Assert.Equal(now.AddMinutes(50), schedule.NextCheck(now.AddMinutes(-10), now));
        Assert.True(schedule.IsDue(now.AddMinutes(-61), now));

        schedule.IntervalMinutes = 15;
        Assert.True(schedule.IsDue(now.AddMinutes(-16), now));
        Assert.False(schedule.IsDue(now.AddMinutes(-5), now));
        Assert.Equal(15, UpdateSchedule.ClampInterval(1));
        Assert.Equal(UpdateSchedule.MaxIntervalMinutes, UpdateSchedule.ClampInterval(50_000));
    }

    [Fact]
    public void Daily_and_weekly_schedules_pick_the_next_chosen_slot()
    {
        var daily = new UpdateSchedule
        {
            Mode = UpdateScheduleMode.Daily,
            DailyTime = new TimeSpan(3, 0, 0),
        };
        var morning = Local(2026, 12, 22, 10, 0);
        var last = Local(2026, 12, 22, 3, 5);
        var nextDaily = daily.NextCheck(last, morning);
        Assert.NotNull(nextDaily);
        Assert.Equal(Local(2026, 12, 23, 3, 0), nextDaily);
        Assert.False(daily.IsDue(last, morning));

        var beforeSlot = Local(2026, 12, 22, 2, 0);
        Assert.Equal(Local(2026, 12, 22, 3, 0), daily.NextCheck(beforeSlot, morning));

        var missed = Local(2026, 12, 21, 3, 5);
        Assert.True(daily.IsDue(missed, morning));

        var weekly = new UpdateSchedule
        {
            Mode = UpdateScheduleMode.Weekly,
            WeeklyTime = new TimeSpan(3, 0, 0),
            WeeklyDays = [DayOfWeek.Sunday, DayOfWeek.Wednesday],
        };
        // 22 Dec 2026 is a Tuesday.
        Assert.Equal(DayOfWeek.Tuesday, morning.DayOfWeek);
        var nextWeekly = weekly.NextCheck(morning, morning);
        Assert.Equal(Local(2026, 12, 23, 3, 0), nextWeekly);

        var sundayMorning = Local(2026, 12, 20, 10, 0);
        Assert.Equal(DayOfWeek.Sunday, sundayMorning.DayOfWeek);
        Assert.Equal(Local(2026, 12, 23, 3, 0), weekly.NextCheck(sundayMorning, sundayMorning));
    }

    [Fact]
    public void Disabled_automatic_updates_have_no_next_check()
    {
        var schedule = new UpdateSchedule { AutoUpdate = false };
        var now = DateTimeOffset.Parse("2026-12-22T10:00:00Z");
        Assert.Null(schedule.NextCheck(now.AddHours(-2), now));
        Assert.False(schedule.IsDue(null, now));
        Assert.Equal("Automatic updates are off.", schedule.Describe());
    }

    [Fact]
    public void Schedule_round_trips_through_settings_ini_and_schema_four()
    {
        var ini = new SetupIni();
        Assert.True(ini.AutoUpdate);
        Assert.Equal("interval", ini.UpdateScheduleMode);
        Assert.Equal(60, ini.UpdateIntervalMinutes);
        var schedule = new UpdateSchedule
        {
            AutoUpdate = true,
            Mode = UpdateScheduleMode.Weekly,
            IntervalMinutes = 120,
            DailyTime = new TimeSpan(4, 30, 0),
            WeeklyTime = new TimeSpan(5, 15, 0),
            WeeklyDays = [DayOfWeek.Tuesday, DayOfWeek.Friday],
        };
        schedule.ApplyTo(ini);
        var loaded = SetupIni.FromIni(ini.ToIni());
        var again = UpdateSchedule.FromSetup(loaded);
        Assert.Equal(UpdateScheduleMode.Weekly, again.Mode);
        Assert.Equal(120, again.IntervalMinutes);
        Assert.Equal(new TimeSpan(4, 30, 0), again.DailyTime);
        Assert.Equal(new[] { DayOfWeek.Tuesday, DayOfWeek.Friday }, again.WeeklyDays);
        Assert.Equal(new TimeSpan(5, 15, 0), again.WeeklyTime);

        var migrated = SettingsMigrator.Migrate("[meta]\nschema=3\n[updates]\nauto_update=true\n");
        Assert.Equal(4, migrated.ToVersion);
        var fromOld = SetupIni.FromIni(migrated.Text);
        Assert.Equal("interval", fromOld.UpdateScheduleMode);
        Assert.Equal(60, fromOld.UpdateIntervalMinutes);
        Assert.Contains("schedule_mode=interval", migrated.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Game_detection_defers_for_games_and_fullscreen_but_not_desktop_apps()
    {
        Assert.True(GameDetection.LooksLikeGame(@"C:\Program Files (x86)\Steam\steamapps\common\Skyrim Special Edition\SkyrimSE.exe"));
        Assert.True(GameDetection.LooksLikeGame(@"D:\Epic Games\Fortnite\FortniteGame\Binaries\Win64\FortniteClient-Win64-Shipping.exe"));
        Assert.True(GameDetection.LooksLikeGame(@"C:\Program Files\GOG Galaxy\Games\The Witcher 3\bin\x64\witcher3.exe"));
        Assert.True(GameDetection.LooksLikeGame(@"C:\XboxGames\Forza Horizon 5\Content\ForzaHorizon5.exe"));
        Assert.True(GameDetection.LooksLikeGame(@"C:\Program Files\Electronic Arts\EA Games\Mass Effect\MassEffect.exe"));
        Assert.True(GameDetection.LooksLikeGame(@"C:\Program Files (x86)\Ubisoft\Ubisoft Game Launcher\games\Assassin's Creed\ACValhalla.exe"));
        Assert.True(GameDetection.LooksLikeGame(@"C:\Program Files (x86)\World of Warcraft\_retail_\Wow.exe"));
        Assert.True(GameDetection.LooksLikeGame(@"C:\Games\SkyrimSE.exe"));
        Assert.True(GameDetection.LooksLikeGame(@"C:\Tools\MyGame.exe", new[] { @"C:\Tools\MyGame.exe" }));

        Assert.False(GameDetection.LooksLikeGame(@"C:\Windows\explorer.exe"));
        Assert.False(GameDetection.LooksLikeGame(@"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        Assert.False(GameDetection.LooksLikeGame(@"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"));
        Assert.False(GameDetection.LooksLikeGame(@"C:\Program Files\Mozilla Firefox\firefox.exe"));
        Assert.False(GameDetection.LooksLikeGame(@"C:\Program Files (x86)\Steam\steam.exe"));
        Assert.False(GameDetection.LooksLikeGame(@"C:\Program Files\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe"));
        Assert.True(GameDetection.IsOrdinaryDesktopApp(@"C:\Windows\explorer.exe"));
        Assert.True(GameDetection.IsOrdinaryDesktopApp(@"C:\Program Files\Google\Chrome\Application\chrome.exe"));

        var desktop = new GameActivitySnapshot
        {
            NotificationState = UserNotificationState.AcceptsNotifications,
            ForegroundPath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            Processes =
            {
                new GameProcessInfo(@"C:\Windows\explorer.exe", "explorer.exe"),
                new GameProcessInfo(@"C:\Program Files\Google\Chrome\Application\chrome.exe", "chrome.exe"),
            },
        };
        var idle = GameDetection.Evaluate(desktop);
        Assert.False(idle.GameActive);

        var fullscreenChrome = new GameActivitySnapshot
        {
            NotificationState = UserNotificationState.AcceptsNotifications,
            FullscreenBorderless = true,
            ForegroundPath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            Processes = { new GameProcessInfo(@"C:\Program Files\Google\Chrome\Application\chrome.exe", "chrome.exe") },
        };
        Assert.False(GameDetection.Evaluate(fullscreenChrome).GameActive);

        var d3d = new GameActivitySnapshot { NotificationState = UserNotificationState.RunningD3dFullScreen };
        Assert.True(GameDetection.Evaluate(d3d).GameActive);
        var busy = new GameActivitySnapshot { NotificationState = UserNotificationState.Busy };
        Assert.True(GameDetection.Evaluate(busy).GameActive);

        var steamGame = new GameActivitySnapshot
        {
            NotificationState = UserNotificationState.AcceptsNotifications,
            Processes = { new GameProcessInfo(@"E:\SteamLibrary\steamapps\common\Skyrim Special Edition\SkyrimSE.exe", "SkyrimSE.exe") },
        };
        var playing = GameDetection.Evaluate(steamGame);
        Assert.True(playing.GameActive);
        Assert.Contains("SkyrimSE.exe", playing.Games);

        Assert.True(GameDetection.ShouldDeferAutomaticInstall(automaticInstall: true, manualInstall: false, gameActive: true));
        Assert.False(GameDetection.ShouldDeferAutomaticInstall(automaticInstall: true, manualInstall: true, gameActive: true));
        Assert.False(GameDetection.ShouldDeferAutomaticInstall(automaticInstall: true, manualInstall: false, gameActive: false));
        Assert.True(GameDetection.ShouldResumeDeferredInstall(deferred: true, autoUpdate: true, gameActive: false));
        Assert.False(GameDetection.ShouldResumeDeferredInstall(deferred: true, autoUpdate: true, gameActive: true));
        Assert.Equal("Update v0.5.15 ready — deferred while gaming", GameDetection.DeferredMessage("0.5.15"));

        Assert.True(GameDetection.WindowCoversMonitor(0, 0, 1920, 1080, 0, 0, 1920, 1080));
        Assert.False(GameDetection.WindowCoversMonitor(100, 100, 800, 600, 0, 0, 1920, 1080));
        Assert.True(GameDetection.NotificationStateMeansGame(UserNotificationState.RunningD3dFullScreen));
        Assert.False(GameDetection.NotificationStateMeansGame(UserNotificationState.AcceptsNotifications));
        Assert.True(GameDetection.TrayReportIsFresh(DateTimeOffset.Now, DateTimeOffset.Now));
        Assert.False(GameDetection.TrayReportIsFresh(DateTimeOffset.Now.AddMinutes(-2), DateTimeOffset.Now));
    }
}
