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

    public static bool AllTasksPresent()
    {
        try
        {
            var result = WindowsCommand.Run("schtasks.exe", new[] { "/Query", "/FO", "LIST" });
            var text = result.StdOut ?? "";
            return StartupTasks.AllNames.All(name =>
                text.Contains(name, StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception ex)
        {
            Log.Info("Could not query startup tasks. " + ex.Message);
            return false;
        }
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
        var result = await WindowsCommand.RunAsync("schtasks.exe", new[] { "/Create", "/F", "/TN", name, "/XML", path }, TimeSpan.FromSeconds(60), cancellationToken).ConfigureAwait(false);
        if (result.Code != 0)
            throw new InvalidOperationException("Could not create startup task '" + name + "'. " + result.StdOut + " " + result.StdErr);
    }
}
