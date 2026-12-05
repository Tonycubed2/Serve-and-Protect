using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class ScheduledTaskQuery
{
    public static IReadOnlyList<ScheduledTaskInfo> Read()
    {
        var result = WindowsCommand.Run("schtasks.exe", new[] { "/Query", "/FO", "LIST", "/V" });
        return ScheduledTaskGuard.ParseList(result.StdOut);
    }

    public static void SetEnabled(string name, bool enabled)
    {
        if (!ScheduledTaskGuard.IsSafeTaskName(name) || ScheduledTaskGuard.IsOwnTask(name))
            return;
        WindowsCommand.Run("schtasks.exe", new[] { "/Change", "/TN", name, enabled ? "/ENABLE" : "/DISABLE" });
    }

    public static void Delete(string name)
    {
        if (!ScheduledTaskGuard.IsSafeToDelete(name))
            return;
        WindowsCommand.Run("schtasks.exe", new[] { "/Delete", "/F", "/TN", name });
    }
}
