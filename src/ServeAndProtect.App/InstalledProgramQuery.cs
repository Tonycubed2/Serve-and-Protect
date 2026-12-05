using Microsoft.Win32;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed record InstalledProgram(string Name, string? Publisher, string ExecutablePath);

internal static class InstalledProgramQuery
{
    public static List<InstalledProgram> Load()
    {
        var found = new Dictionary<string, InstalledProgram>(StringComparer.OrdinalIgnoreCase);
        var rows = new List<UninstallRow>();
        ReadUninstall(RegistryHive.LocalMachine, RegistryView.Registry64, rows);
        ReadUninstall(RegistryHive.LocalMachine, RegistryView.Registry32, rows);
        ReadUninstall(RegistryHive.CurrentUser, RegistryView.Default, rows);
        var steam = SteamInstallIndex.Discover(rows);
        foreach (var row in rows)
        {
            foreach (var exe in ResolveExes(row, steam))
                Add(found, exe.Name, row.Publisher, exe.Path);
        }

        ReadShortcuts(found);
        AddScriptExtenderRows(found);
        return found.Values.OrderBy(item => item.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static void ReadUninstall(RegistryHive hive, RegistryView view, List<UninstallRow> rows)
    {
        var paths = hive == RegistryHive.CurrentUser
            ? new[] { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" }
            : new[]
            {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            };

        foreach (var path in paths)
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, view).OpenSubKey(path);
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

                    rows.Add(new UninstallRow(
                        subName,
                        name.Trim(),
                        key.GetValue("Publisher") as string,
                        key.GetValue("DisplayIcon") as string,
                        (key.GetValue("InstallLocation") as string)?.Trim().Trim('"'),
                        key.GetValue("UninstallString") as string));
                }
            }
            catch (Exception ex)
            {
                Log.Info("Could not read uninstall entries from " + hive + " " + path + ". " + ex.Message);
            }
        }
    }

    private static IEnumerable<(string Name, string Path)> ResolveExes(UninstallRow row, SteamInstallIndex steam)
    {
        var iconExe = ProgramExeResolver.ParseDisplayIcon(row.DisplayIcon);
        if (iconExe is not null && File.Exists(iconExe))
        {
            yield return (row.Name, iconExe);
            yield break;
        }

        var folders = new List<string>();
        void AddFolder(string? folder)
        {
            if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder))
                return;
            var value = folder.Trim().Trim('"').TrimEnd('\\');
            if (!folders.Any(existing => string.Equals(existing, value, StringComparison.OrdinalIgnoreCase)))
                folders.Add(value);
        }

        foreach (var candidate in ProgramExeResolver.CandidateDirectories(row.InstallLocation, row.UninstallString, row.DisplayIcon))
            AddFolder(candidate);

        var appId = SteamVdf.AppIdFrom(row.KeyName, row.UninstallString);
        if (appId is not null)
        {
            foreach (var folder in steam.FoldersFor(appId))
                AddFolder(folder);
        }

        if (!string.IsNullOrWhiteSpace(row.InstallLocation))
        {
            foreach (var folder in steam.RelocateCommonFolder(row.InstallLocation))
                AddFolder(folder);
        }

        foreach (var folder in folders)
        {
            var chosen = ProgramExeResolver.Choose(ListExes(folder), row.Name);
            if (chosen is not null)
            {
                yield return (row.Name, chosen);
                yield break;
            }
        }
    }

    private static void AddScriptExtenderRows(Dictionary<string, InstalledProgram> found)
    {
        var folders = found.Values
            .Select(program => Path.GetDirectoryName(program.ExecutablePath))
            .Where(folder => !string.IsNullOrWhiteSpace(folder))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        foreach (var folder in folders)
        {
            var files = ListExes(folder!);
            var already = found.Values
                .Where(program => string.Equals(Path.GetDirectoryName(program.ExecutablePath), folder, StringComparison.OrdinalIgnoreCase))
                .ToList();
            var loaders = ProgramExeResolver.ScriptExtenderLoaders(files, already.FirstOrDefault()?.ExecutablePath);
            if (loaders.Count == 0)
                continue;

            var baseName = already
                .OrderBy(program => program.Name.Contains("Creation Kit", StringComparison.OrdinalIgnoreCase) ? 1 : 0)
                .First().Name;
            foreach (var loader in loaders)
                Add(found, ProgramExeResolver.ScriptExtenderDisplayName(baseName), already[0].Publisher, loader);
        }
    }

    private static IReadOnlyList<ProgramExeResolver.TopLevelFile> ListExes(string directory)
    {
        try
        {
            return Directory.GetFiles(directory, "*.exe", SearchOption.TopDirectoryOnly)
                .Select(path =>
                {
                    long length = 0;
                    try
                    {
                        length = new FileInfo(path).Length;
                    }
                    catch
                    {
                        // Size is only used as a tie-break.
                    }

                    return new ProgramExeResolver.TopLevelFile(path, Path.GetFileName(path), length);
                })
                .ToList();
        }
        catch
        {
            return Array.Empty<ProgramExeResolver.TopLevelFile>();
        }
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
                        if (target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                            && File.Exists(target)
                            && !ProgramExeResolver.IsIgnoredExecutable(target))
                        {
                            Add(found, Path.GetFileNameWithoutExtension(link), null, target);
                        }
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

    internal sealed record UninstallRow(
        string KeyName,
        string Name,
        string? Publisher,
        string? DisplayIcon,
        string? InstallLocation,
        string? UninstallString);
}

internal sealed class SteamInstallIndex
{
    private readonly Dictionary<string, List<string>> _folders = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _libraries = new();

    public static SteamInstallIndex Discover(IEnumerable<InstalledProgramQuery.UninstallRow> rows)
    {
        var index = new SteamInstallIndex();
        var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddRoot(string? path)
        {
            if (string.IsNullOrWhiteSpace(path))
                return;
            var value = path.Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');
            if (value.Length == 0)
                return;
            if (File.Exists(value) && value.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                value = Path.GetDirectoryName(value) ?? value;
            if (Directory.Exists(value))
                roots.Add(value);
        }

        AddRoot(ReadSteamPath(RegistryHive.LocalMachine, RegistryView.Registry32, "InstallPath"));
        AddRoot(ReadSteamPath(RegistryHive.LocalMachine, RegistryView.Registry64, "InstallPath"));
        AddRoot(ReadSteamPath(RegistryHive.CurrentUser, RegistryView.Default, "SteamPath"));
        AddRoot(ReadSteamPath(RegistryHive.CurrentUser, RegistryView.Default, "InstallPath"));

        foreach (var row in rows)
        {
            var token = ProgramExeResolver.FirstPathToken(row.UninstallString);
            if (ProgramExeResolver.IsSteamClient(token))
                AddRoot(token);
        }

        var libraries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var root in roots)
        {
            libraries.Add(root);
            var vdf = Path.Combine(root, "steamapps", "libraryfolders.vdf");
            if (!File.Exists(vdf))
                continue;
            try
            {
                foreach (var path in SteamVdf.LibraryPaths(File.ReadAllText(vdf)))
                {
                    if (Directory.Exists(path))
                        libraries.Add(path);
                }
            }
            catch (Exception ex)
            {
                Log.Info("Could not read " + vdf + ". " + ex.Message);
            }
        }

        foreach (var library in libraries)
        {
            index._libraries.Add(library);
            var apps = Path.Combine(library, "steamapps");
            if (!Directory.Exists(apps))
                continue;
            try
            {
                foreach (var manifestPath in Directory.GetFiles(apps, "appmanifest_*.acf"))
                {
                    var parsed = SteamVdf.ParseAppState(File.ReadAllText(manifestPath));
                    if (parsed is null)
                        continue;
                    var folder = SteamVdf.CommonFolder(library, parsed.InstallDir);
                    if (!Directory.Exists(folder))
                        continue;
                    if (!index._folders.TryGetValue(parsed.AppId, out var list))
                    {
                        list = new List<string>();
                        index._folders[parsed.AppId] = list;
                    }

                    if (!list.Any(existing => string.Equals(existing, folder, StringComparison.OrdinalIgnoreCase)))
                        list.Add(folder);
                }
            }
            catch (Exception ex)
            {
                Log.Info("Could not read Steam app manifests in " + apps + ". " + ex.Message);
            }
        }

        return index;
    }

    public IReadOnlyList<string> FoldersFor(string appId) =>
        _folders.TryGetValue(appId, out var list) ? list : Array.Empty<string>();

    public IEnumerable<string> RelocateCommonFolder(string installLocation)
    {
        var location = installLocation.Replace('/', '\\');
        var marker = @"steamapps\common\";
        var at = location.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (at < 0)
            yield break;
        var relative = location[at..].TrimEnd('\\');
        foreach (var library in _libraries)
        {
            var candidate = Path.Combine(library, relative);
            if (Directory.Exists(candidate))
                yield return candidate;
        }
    }

    private static string? ReadSteamPath(RegistryHive hive, RegistryView view, string valueName)
    {
        try
        {
            using var key = RegistryKey.OpenBaseKey(hive, view).OpenSubKey(@"SOFTWARE\Valve\Steam");
            return key?.GetValue(valueName) as string;
        }
        catch
        {
            return null;
        }
    }
}
