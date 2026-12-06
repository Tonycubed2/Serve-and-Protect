namespace ServeAndProtect.Core;

/// <summary>
/// How a user-chosen Exit should end the process, and how the watchdog should treat that Exit.
/// </summary>
public static class AppExitPolicy
{
    public const string MarkerFileName = "user-exited.txt";
    public static readonly TimeSpan ShutdownTimeout = TimeSpan.FromSeconds(3);

    /// <summary>
    /// The watchdog and other scheduled helpers must not start the guard after the user chose Exit.
    /// A later interactive launch (the user opening the exe) is allowed and clears the marker.
    /// </summary>
    public static bool ScheduledHelperShouldStartGuard(bool userExitedMarkerPresent) =>
        !userExitedMarkerPresent;

    public static bool IsScheduledHelper(IEnumerable<string> args) =>
        args.Any(arg => arg.Equals("--ensure-defender", StringComparison.OrdinalIgnoreCase));
}
