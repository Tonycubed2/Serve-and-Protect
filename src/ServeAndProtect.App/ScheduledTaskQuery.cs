using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class ScheduledTaskQuery
{
    public static IReadOnlyList<ScheduledTaskInfo> Read()
    {
        var result = WindowsCommand.Run("schtasks.exe", new[] { "/Query", "/FO", "LIST", "/V" });
        return ScheduledTaskGuard.ParseList(result.StdOut);
    }

    public static void SetEnabled(string name, bool enabled) => TrySetEnabled(name, enabled);

    /// <summary>True when Task Scheduler accepted the change. False when the task is already gone or the name is not safe.</summary>
    public static bool TrySetEnabled(string name, bool enabled)
    {
        if (!ScheduledTaskGuard.IsSafeTaskName(name) || ScheduledTaskGuard.IsOwnTask(name))
            return false;
        var result = WindowsCommand.Run("schtasks.exe", new[] { "/Change", "/TN", name, enabled ? "/ENABLE" : "/DISABLE" });
        return result.Code == 0;
    }

    public static void Delete(string name)
    {
        if (!ScheduledTaskGuard.IsSafeToDelete(name))
            return;
        WindowsCommand.Run("schtasks.exe", new[] { "/Delete", "/F", "/TN", name });
    }
}
