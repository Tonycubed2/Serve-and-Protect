using Microsoft.Win32;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class RegistryGuard
{
    private static readonly (RegistryHive Hive, string Path, string[]? Only)[] RunKeys =
    [
        (RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", null),
        (RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", null),
        (RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", null),
        (RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", null),
        (RegistryHive.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", null),
        (RegistryHive.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", null),
        (RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", new[] { "Shell", "Userinit" }),
    ];

    public static Dictionary<string, string> ReadRunValues()
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (hive, path, only) in RunKeys)
            Read(hive, path, only, values);
        return values;
    }

    public static void DeleteRunValue(string id)
    {
        var split = id.Split('|');
        if (split.Length != 3)
            return;

        if (split[0] == "HKCU")
        {
            using var userKey = UserScope.OpenCurrentUser(split[1], writable: true);
            userKey?.DeleteValue(split[2], throwOnMissingValue: false);
            return;
        }

        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.OpenSubKey(split[1], writable: true);
        key?.DeleteValue(split[2], throwOnMissingValue: false);
    }

    public static void RestoreRunValue(string id, string data)
    {
        var split = id.Split('|');
        if (split.Length != 3)
            return;

        if (split[0] == "HKCU")
        {
            using var userKey = UserScope.OpenCurrentUser(split[1], writable: true);
            userKey?.SetValue(split[2], data, RegistryValueKind.String);
            return;
        }

        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.CreateSubKey(split[1], writable: true);
        key?.SetValue(split[2], data, RegistryValueKind.String);
    }

    public static bool RevertSystemRestoreDisable()
    {
        var changed = false;
        changed |= Revert(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore");
        changed |= Revert(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore");
        return changed;
    }

    public static List<SnapshotItem> ReadServices()
    {
        var list = new List<SnapshotItem>();
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        if (key is null)
            return list;

        foreach (var name in key.GetSubKeyNames())
        {
            using var sub = key.OpenSubKey(name);
            if (sub?.GetValue("ImagePath") is not string image)
                continue;
            list.Add(new SnapshotItem { Key = name, ValueName = name, Data = image });
        }

        return list;
    }

    public static List<SnapshotItem> ReadUninstall()
    {
        var list = new List<SnapshotItem>();
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
        if (key is null)
            return list;

        foreach (var name in key.GetSubKeyNames())
        {
            using var sub = key.OpenSubKey(name);
            var display = sub?.GetValue("DisplayName") as string ?? name;
            var uninstall = sub?.GetValue("UninstallString") as string;
            list.Add(new SnapshotItem { Key = name, ValueName = name, Data = display + " | " + uninstall });
        }

        return list;
    }

    private static bool Revert(RegistryKey root, string path)
    {
        using var key = root.OpenSubKey(path, writable: true);
        if (key is null)
            return false;

        var changed = false;
        foreach (var name in new[] { "DisableSR", "DisableConfig" })
        {
            if (key.GetValue(name) is int value && RestorePointGuard.ShouldRevertSystemRestoreDisabled(value))
            {
                key.SetValue(name, 0, RegistryValueKind.DWord);
                changed = true;
                Log.Info("Turned System Restore back on. " + path + "\\" + name + " was " + value + ".");
            }
        }

        return changed;
    }

    private static void Read(RegistryHive hive, string path, string[]? only, Dictionary<string, string> values)
    {
        try
        {
            using var baseKey = hive == RegistryHive.CurrentUser ? null : RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var key = baseKey is null ? UserScope.OpenCurrentUser(path) : baseKey.OpenSubKey(path);
            if (key is null)
                return;

            var prefix = (hive == RegistryHive.CurrentUser ? "HKCU" : "HKLM") + "|" + path + "|";
            foreach (var name in key.GetValueNames())
            {
                if (only is not null && !only.Contains(name, StringComparer.OrdinalIgnoreCase))
                    continue;
                values[prefix + name] = key.GetValue(name)?.ToString() ?? "";
            }
        }
        catch (Exception ex)
        {
            Log.Error("Could not read " + path + ". " + ex.Message);
        }
    }
}
