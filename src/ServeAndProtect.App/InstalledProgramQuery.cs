using Microsoft.Win32;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed record InstalledProgram(string Name, string? Publisher, string ExecutablePath);

internal static class InstalledProgramQuery
{
    public static List<InstalledProgram> Load()
    {
        var found = new Dictionary<string, InstalledProgram>(StringComparer.OrdinalIgnoreCase);
        ReadUninstall(RegistryView.Registry64, found);
        ReadUninstall(RegistryView.Registry32, found);
        ReadShortcuts(found);
        return found.Values.OrderBy(item => item.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static void ReadUninstall(RegistryView view, Dictionary<string, InstalledProgram> found)
    {
        foreach (var path in new[]
        {
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        })
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view).OpenSubKey(path);
            if (root is null)
                continue;

            foreach (var subName in root.GetSubKeyNames())
            {
                using var key = root.OpenSubKey(subName);
                if (key is null)
                    continue;
                if (key.GetValue("SystemComponent") is int system && system == 1)
                    continue;
                if (key.GetValue("ParentKeyName") is string parent && parent.Length > 0)
                    continue;

                var name = key.GetValue("DisplayName") as string;
                if (string.IsNullOrWhiteSpace(name))
                    continue;
                if (name.StartsWith("Security Update", StringComparison.OrdinalIgnoreCase)
                    || name.StartsWith("Update for", StringComparison.OrdinalIgnoreCase)
                    || name.StartsWith("Hotfix", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var exe = ResolveExe(key);
                if (exe is null)
                    continue;

                Add(found, name.Trim(), key.GetValue("Publisher") as string, exe);
            }
        }
    }

    private static string? ResolveExe(RegistryKey key)
    {
        var icon = key.GetValue("DisplayIcon") as string;
        var fromIcon = FirstExistingExe(icon);
        if (fromIcon is not null)
            return fromIcon;

        var location = (key.GetValue("InstallLocation") as string)?.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(location) || !Directory.Exists(location))
            return null;

        try
        {
            var exes = Directory.GetFiles(location, "*.exe", SearchOption.TopDirectoryOnly);
            return exes.Length == 1 ? exes[0] : null;
        }
        catch
        {
            return null;
        }
    }

    private static string? FirstExistingExe(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        var path = raw.Split(',')[0].Trim().Trim('"');
        if (path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(path))
            return path;
        return null;
    }

    private static void ReadShortcuts(Dictionary<string, InstalledProgram> found)
    {
        try
        {
            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType is null)
                return;

            dynamic shell = Activator.CreateInstance(shellType)!;
            foreach (var root in new[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
                Environment.GetFolderPath(Environment.SpecialFolder.Programs),
            })
            {
                if (!Directory.Exists(root))
                    continue;

                foreach (var link in Directory.EnumerateFiles(root, "*.lnk", SearchOption.AllDirectories).Take(400))
                {
                    try
                    {
                        dynamic shortcut = shell.CreateShortcut(link);
                        string target = shortcut.TargetPath;
                        if (target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(target))
                            Add(found, Path.GetFileNameWithoutExtension(link), null, target);
                    }
                    catch
                    {
                        // A broken shortcut is skipped.
                    }
                }
            }
        }
        catch (Exception ex)
        {
            Log.Info("Start menu shortcuts were not added to the program list. " + ex.Message);
        }
    }

    private static void Add(Dictionary<string, InstalledProgram> found, string name, string? publisher, string exe)
    {
        var key = WinPath.Normalize(exe);
        if (key.Length == 0 || found.ContainsKey(key))
            return;
        found.Add(key, new InstalledProgram(name, publisher, exe));
    }
}
