using System.ServiceProcess;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Turns Defender real-time protection back on whenever Serve and Protect is not running to manage it.
/// Used by the five-minute watchdog task, by crash handlers and by Uninstall.
/// </summary>
internal static class DefenderSafetyNet
{
    public static bool ServiceInstalled()
    {
        try
        {
            using var controller = new ServiceController(ServiceSetup.ServiceName);
            _ = controller.Status;
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static ServiceControllerStatus? ServiceStatus()
    {
        try
        {
            using var controller = new ServiceController(ServiceSetup.ServiceName);
            return controller.Status;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>The watchdog: leave Defender alone while the guard runs, otherwise turn real-time protection on.</summary>
    public static int EnsureDefender()
    {
        try
        {
            if (Mutex.TryOpenExisting(StartupTasks.MutexName, out var existing))
            {
                existing.Dispose();
                Log.Info("The guard is running, so the watchdog left Defender real-time protection under its control.");
                return 0;
            }
        }
        catch (Exception ex)
        {
            Log.Info("The watchdog could not inspect the guard lock and left Defender unchanged. " + ex.Message);
            return 0;
        }

        if (ServiceStatus() is ServiceControllerStatus.StartPending)
        {
            Log.Info("The service is starting, so the watchdog waited.");
            return 0;
        }

        var detail = EnableNow();
        return detail.Contains("is on", StringComparison.OrdinalIgnoreCase) ? 0 : 1;
    }

    /// <summary>Real-time protection on, and the app's temporary program exclusions removed.</summary>
    public static string EnableNow()
    {
        var detail = "";
        try
        {
            var task = Task.Run(() => new DefenderController().EnableRealtimeAsync().ConfigureAwait(false).GetAwaiter().GetResult());
            if (task.Wait(TimeSpan.FromSeconds(60)))
                detail = task.Result;
            else
                Log.Error("Turning Defender real-time protection back on timed out.");
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }

        try
        {
            GuardEngine.RemoveOwnExclusions(UserConfig.Load());
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }

        return detail;
    }
}
