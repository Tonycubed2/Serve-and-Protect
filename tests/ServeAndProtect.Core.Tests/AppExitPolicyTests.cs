using ServeAndProtect.Core;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class AppExitPolicyTests
{
    [Fact]
    public void Marker_file_and_shutdown_timeout_match_the_exit_contract()
    {
        Assert.Equal("user-exited.txt", AppExitPolicy.MarkerFileName);
        Assert.Equal(TimeSpan.FromSeconds(3), AppExitPolicy.ShutdownTimeout);
    }

    [Fact]
    public void Watchdog_must_not_start_the_guard_after_the_user_chose_Exit()
    {
        Assert.False(AppExitPolicy.ScheduledHelperShouldStartGuard(userExitedMarkerPresent: true));
        Assert.True(AppExitPolicy.ScheduledHelperShouldStartGuard(userExitedMarkerPresent: false));
    }

    [Fact]
    public void Ensure_defender_is_a_scheduled_helper_and_does_not_look_like_an_interactive_launch()
    {
        Assert.True(AppExitPolicy.IsScheduledHelper(new[] { "--ensure-defender" }));
        Assert.True(AppExitPolicy.IsScheduledHelper(new[] { "--Ensure-Defender" }));
        Assert.False(AppExitPolicy.IsScheduledHelper(Array.Empty<string>()));
        Assert.False(AppExitPolicy.IsScheduledHelper(new[] { "--list-programs" }));
    }

    [Fact]
    public void Closing_the_window_stays_in_the_tray_but_Exit_ends_the_app()
    {
        Assert.True(ScheduledTaskGuard.ShouldKeepRunning(AppCloseReason.UserClosedWindow));
        Assert.False(ScheduledTaskGuard.ShouldKeepRunning(AppCloseReason.ExitMenu));
        Assert.False(ScheduledTaskGuard.ShouldKeepRunning(AppCloseReason.Uninstall));
        Assert.False(ScheduledTaskGuard.ShouldKeepRunning(AppCloseReason.WindowsShutdown));
    }
}
