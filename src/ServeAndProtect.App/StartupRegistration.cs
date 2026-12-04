using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class StartupRegistration
{
    public static void Install(string exePath)
    {
        AppPaths.Ensure();
        Create(StartupTasks.InteractiveTaskName, StartupTasks.InteractiveXml(exePath));
        Create(StartupTasks.BootRestoreTaskName, StartupTasks.BootRestoreXml(exePath));
        Create(StartupTasks.WatchdogTaskName, StartupTasks.WatchdogXml(exePath));
        Log.Info("Startup tasks registered for " + exePath);
    }

    public static void Remove()
    {
        foreach (var name in StartupTasks.AllNames)
        {
            var result = WindowsCommand.Run("schtasks.exe", new[] { "/Delete", "/TN", name, "/F" });
            Log.Info("Delete task " + name + " exited " + result.Code + " " + result.StdOut + result.StdErr);
        }
    }

    private static void Create(string name, string xml)
    {
        var path = Path.Combine(AppPaths.TaskDir, name.Replace(' ', '-') + ".xml");
        File.WriteAllText(path, xml);
        var result = WindowsCommand.Run("schtasks.exe", new[] { "/Create", "/F", "/TN", name, "/XML", path });
        if (result.Code != 0)
            throw new InvalidOperationException("Could not create startup task '" + name + "'. " + result.StdOut + " " + result.StdErr);
    }
}
