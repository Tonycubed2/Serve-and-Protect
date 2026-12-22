using System.Diagnostics;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Reads game signals. The tray runs in the user's session, so it can call SHQueryUserNotificationState
/// and inspect fullscreen windows. The Session 0 service cannot see that desktop; it uses the tray
/// report plus a process scan of interactive sessions.
/// </summary>
internal static class GameActivityProbe
{
    private static readonly object Gate = new();
    private static GameActivityReport? _tray;

    public static void RememberTrayReport(GameActivityReport? report)
    {
        if (report is null)
            return;
        lock (Gate)
            _tray = report;
    }

    public static GameActivityReport? LatestTrayReport()
    {
        lock (Gate)
            return _tray;
    }

    public static bool RunningInUserSession => Process.GetCurrentProcess().SessionId != 0;

    public static GameActivityReport CaptureLocal(IReadOnlyList<string>? checkedPrograms = null)
    {
        var processes = InteractiveProcessPaths();
        var (hwnd, pid) = SessionAgent.Foreground();
        var foreground = pid > 0 ? ProcessInspector.QueryPath(pid) : "";
        return new GameActivityReport
        {
            NotificationState = QueryNotificationState(),
            FullscreenBorderless = IsFullscreenBorderless(hwnd),
            ForegroundPath = foreground,
            RunningPaths = processes,
            ObservedAt = DateTimeOffset.Now,
        };
    }

    public static GameActivitySnapshot CaptureForDecision(IReadOnlyList<string> checkedPrograms)
    {
        var tray = LatestTrayReport();
        var fresh = GameDetection.TrayReportIsFresh(tray?.ObservedAt, DateTimeOffset.Now);
        var local = RunningInUserSession ? CaptureLocal(checkedPrograms) : null;
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var path in InteractiveProcessPaths())
            paths.Add(path);
        if (fresh && tray is not null)
        {
            foreach (var path in tray.RunningPaths)
            {
                if (!string.IsNullOrWhiteSpace(path))
                    paths.Add(path);
            }
        }

        var notification = UserNotificationState.Unknown;
        var fullscreen = false;
        string? foreground = null;
        if (fresh && tray is not null)
        {
            notification = Enum.IsDefined(typeof(UserNotificationState), tray.NotificationState)
                ? (UserNotificationState)tray.NotificationState
                : UserNotificationState.Unknown;
            fullscreen = tray.FullscreenBorderless;
            foreground = tray.ForegroundPath;
        }
        else if (local is not null)
        {
            notification = Enum.IsDefined(typeof(UserNotificationState), local.NotificationState)
                ? (UserNotificationState)local.NotificationState
                : UserNotificationState.Unknown;
            fullscreen = local.FullscreenBorderless;
            foreground = local.ForegroundPath;
        }

        return new GameActivitySnapshot
        {
            NotificationState = notification,
            FullscreenBorderless = fullscreen,
            ForegroundPath = foreground,
            Processes = paths.Select(path => new GameProcessInfo(path, WinPath.FileName(path))).ToList(),
            CheckedPrograms = checkedPrograms.ToList(),
            ObservedAt = DateTimeOffset.Now,
        };
    }

    public static GameDetectionResult Detect(IReadOnlyList<string> checkedPrograms) =>
        GameDetection.Evaluate(CaptureForDecision(checkedPrograms));

    public static int QueryNotificationState()
    {
        try
        {
            if (NativeMethods.SHQueryUserNotificationState(out var state) == 0)
                return state;
        }
        catch
        {
            // Older Windows or a Session 0 caller. Process and window checks still run.
        }

        return (int)UserNotificationState.Unknown;
    }

    public static bool IsFullscreenBorderless(IntPtr window)
    {
        if (window == IntPtr.Zero)
            return false;
        try
        {
            if (!NativeMethods.GetWindowRect(window, out var rect))
                return false;
            var monitor = NativeMethods.MonitorFromWindow(window, NativeMethods.MonitorDefaultToNearest);
            if (monitor == IntPtr.Zero)
                return false;
            var info = new NativeMethods.MonitorInfo { Size = System.Runtime.InteropServices.Marshal.SizeOf<NativeMethods.MonitorInfo>() };
            if (!NativeMethods.GetMonitorInfo(monitor, ref info))
                return false;
            return GameDetection.WindowCoversMonitor(
                rect.Left, rect.Top, rect.Right, rect.Bottom,
                info.Monitor.Left, info.Monitor.Top, info.Monitor.Right, info.Monitor.Bottom);
        }
        catch
        {
            return false;
        }
    }

    public static List<string> InteractiveProcessPaths()
    {
        var list = new List<string>();
        try
        {
            foreach (var process in ProcessInspector.Snapshot())
            {
                if (string.IsNullOrWhiteSpace(process.Path))
                    continue;
                if (!IsInteractiveSession(process.Pid))
                    continue;
                list.Add(process.Path);
            }
        }
        catch
        {
            // A failed process scan only means game detection falls back to the tray report.
        }

        return list;
    }

    private static bool IsInteractiveSession(int pid)
    {
        try
        {
            if (!NativeMethods.ProcessIdToSessionId((uint)pid, out var session))
                return true;
            return session != 0;
        }
        catch
        {
            return true;
        }
    }
}
