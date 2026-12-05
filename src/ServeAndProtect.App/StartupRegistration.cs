using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class StartupRegistration
{
    public static void Install(string exePath) =>
        InstallAsync(exePath).ConfigureAwait(false).GetAwaiter().GetResult();

    public static async Task InstallAsync(string exePath, CancellationToken cancellationToken = default)
    {
        AppPaths.Ensure();
        await CreateAsync(StartupTasks.InteractiveTaskName, StartupTasks.InteractiveXml(exePath), cancellationToken).ConfigureAwait(false);
        await CreateAsync(StartupTasks.BootRestoreTaskName, StartupTasks.BootRestoreXml(exePath), cancellationToken).ConfigureAwait(false);
        await CreateAsync(StartupTasks.WatchdogTaskName, StartupTasks.WatchdogXml(exePath), cancellationToken).ConfigureAwait(false);
        Log.Info("Startup tasks registered for " + exePath);
    }

    /// <summary>Installed build: the tray icon for every user at sign-in, and the Defender watchdog. The service does the guarding.</summary>
    public static async Task InstallServiceModeAsync(string trayExePath, CancellationToken cancellationToken = default)
    {
        AppPaths.Ensure();
        await CreateAsync(StartupTasks.InteractiveTaskName, StartupTasks.TrayXml(trayExePath), cancellationToken).ConfigureAwait(false);
        await CreateAsync(StartupTasks.WatchdogTaskName, StartupTasks.WatchdogXml(trayExePath), cancellationToken).ConfigureAwait(false);
        Log.Info("Service-mode startup tasks registered for " + trayExePath);
    }

    public static bool AllTasksPresent()
    {
        try
        {
            return StartupTasks.AllNames.All(TaskLooksPresent);
        }
        catch (Exception ex)
        {
            Log.Info("Could not query startup tasks. " + ex.Message);
            return false;
        }
    }

    /// <summary>
    /// A SYSTEM task can exist and still return "Access is denied" to a non-admin query.
    /// "The system cannot find" is the missing-task message from schtasks.
    /// </summary>
    public static bool TaskLooksPresent(string name)
    {
        var result = WindowsCommand.Run("schtasks.exe", new[] { "/Query", "/TN", name });
        var text = (result.StdOut ?? "") + " " + (result.StdErr ?? "");
        if (text.Contains("cannot find", StringComparison.OrdinalIgnoreCase)
            || text.Contains("does not exist", StringComparison.OrdinalIgnoreCase))
            return false;
        if (result.Code == 0)
            return true;
        if (text.Contains("Access is denied", StringComparison.OrdinalIgnoreCase)
            || text.Contains("access denied", StringComparison.OrdinalIgnoreCase))
            return true;
        return false;
    }

    public static void Remove()
    {
        foreach (var name in StartupTasks.AllNames)
        {
            var result = WindowsCommand.Run("schtasks.exe", new[] { "/Delete", "/TN", name, "/F" });
            Log.Info("Delete task " + name + " exited " + result.Code + " " + result.StdOut + result.StdErr);
        }
    }

    private static async Task CreateAsync(string name, string xml, CancellationToken cancellationToken)
    {
        var path = Path.Combine(AppPaths.TaskDir, name.Replace(' ', '-') + ".xml");
        await File.WriteAllTextAsync(path, xml, cancellationToken).ConfigureAwait(false);
        var args = new List<string> { "/Create", "/F", "/TN", name, "/XML", path };
        if (name != StartupTasks.InteractiveTaskName)
            args.AddRange(new[] { "/RU", "SYSTEM" });
        var result = await WindowsCommand.RunAsync("schtasks.exe", args, TimeSpan.FromSeconds(60), cancellationToken).ConfigureAwait(false);
        if (result.Code != 0)
            throw new InvalidOperationException("Could not create startup task '" + name + "'. " + result.StdOut + " " + result.StdErr);
        Log.Info("Created scheduled task " + name + ".");
    }
}
