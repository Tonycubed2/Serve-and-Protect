using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using ServeAndProtect.Core;
using Microsoft.Win32;

namespace ServeAndProtect;

/// <summary>
/// The person whose files and settings are protected. In the tray this is simply the current user.
/// In the service (running as LocalSystem) it is the user signed in at the console, or, before anyone
/// signs in, the last user seen. Their folders come from their own registry hive, so a Documents folder
/// moved to OneDrive is still found; when the hive is not loaded the last known folders are used.
/// </summary>
internal static class UserScope
{
    private const string DownloadsGuid = "{374DE290-123F-4565-9164-39C4925E467B}";
    private static readonly object Gate = new();
    private static Target? _current;

    private static readonly Dictionary<Environment.SpecialFolder, string> ShellFolderNames = new()
    {
        [Environment.SpecialFolder.MyDocuments] = "Personal",
        [Environment.SpecialFolder.Desktop] = "Desktop",
        [Environment.SpecialFolder.DesktopDirectory] = "Desktop",
        [Environment.SpecialFolder.MyPictures] = "My Pictures",
        [Environment.SpecialFolder.MyVideos] = "My Video",
        [Environment.SpecialFolder.MyMusic] = "My Music",
        [Environment.SpecialFolder.Startup] = "Startup",
        [Environment.SpecialFolder.LocalApplicationData] = "Local AppData",
        [Environment.SpecialFolder.ApplicationData] = "AppData",
        [Environment.SpecialFolder.Programs] = "Programs",
    };

    private static readonly Dictionary<string, string> DefaultRelative = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Personal"] = "Documents",
        ["Desktop"] = "Desktop",
        ["My Pictures"] = "Pictures",
        ["My Video"] = "Videos",
        ["My Music"] = "Music",
        ["Startup"] = @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
        ["Local AppData"] = @"AppData\Local",
        ["AppData"] = @"AppData\Roaming",
        ["Programs"] = @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs",
        [DownloadsGuid] = "Downloads",
    };

    public sealed record Target(string? Sid, string ProfilePath, Dictionary<string, string> Folders);

    /// <summary>True when this process is LocalSystem (the service).</summary>
    public static bool IsSystem { get; } = IsLocalSystem();

    public static Target Current
    {
        get
        {
            lock (Gate)
                return _current ??= Resolve();
        }
    }

    /// <summary>Re-reads who is signed in. Returns true when the protected user changed.</summary>
    public static bool Refresh()
    {
        var next = Resolve();
        lock (Gate)
        {
            var changed = _current is not null && !string.Equals(_current.Sid, next.Sid, StringComparison.OrdinalIgnoreCase);
            _current = next;
            return changed;
        }
    }

    public static string? CurrentSid => Current.Sid;

    public static string Folder(Environment.SpecialFolder special)
    {
        if (!IsSystem || !ShellFolderNames.TryGetValue(special, out var name))
        {
            if (special == Environment.SpecialFolder.UserProfile && IsSystem)
                return Current.ProfilePath;
            return Environment.GetFolderPath(special);
        }

        return Current.Folders.TryGetValue(name, out var path) ? path : "";
    }

    public static string DownloadsFolder()
    {
        if (!IsSystem)
        {
            var known = KnownFolderPath(new Guid(DownloadsGuid.Trim('{', '}')));
            return known ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        }

        return Current.Folders.TryGetValue(DownloadsGuid, out var path) ? path : Path.Combine(Current.ProfilePath, "Downloads");
    }

    /// <summary>
    /// The protected user's HKEY_CURRENT_USER. In the service this is HKEY_USERS\&lt;SID&gt;, which is
    /// only loaded while that user is signed in (or a program runs as them); null otherwise.
    /// </summary>
    public static RegistryKey? OpenCurrentUser(string subKey, bool writable = false)
    {
        if (!IsSystem)
            return writable ? Registry.CurrentUser.CreateSubKey(subKey, true) : Registry.CurrentUser.OpenSubKey(subKey);
        var sid = Current.Sid;
        if (string.IsNullOrEmpty(sid))
            return null;
        try
        {
            using var root = Registry.Users.OpenSubKey(sid, writable);
            if (root is null)
                return null;
            return writable ? root.CreateSubKey(subKey, true) : root.OpenSubKey(subKey);
        }
        catch (Exception ex)
        {
            Log.Error("Could not open the signed-in user's registry key " + subKey + ". " + ex.Message);
            return null;
        }
    }

    /// <summary>
    /// Which user's registry the service reads, and whether it is loaded right now (see <see cref="UserHivePolicy"/>).
    /// In the tray HKEY_CURRENT_USER is always loaded.
    /// </summary>
    public static string HiveState()
    {
        if (!IsSystem)
            return UserHivePolicy.State("self", true);
        var sid = Current.Sid;
        if (string.IsNullOrEmpty(sid))
            return UserHivePolicy.State(null, false);
        try
        {
            using var root = Registry.Users.OpenSubKey(sid + @"\Software");
            return UserHivePolicy.State(sid, root is not null);
        }
        catch
        {
            return UserHivePolicy.State(sid, false);
        }
    }

    private static bool IsLocalSystem()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return identity.IsSystem;
        }
        catch
        {
            return false;
        }
    }

    private static Target Resolve()
    {
        if (!IsSystem)
        {
            string? sid = null;
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                sid = identity.User?.Value;
            }
            catch
            {
                // Leave the SID empty.
            }

            return new Target(sid, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));
        }

        var chosen = ConsoleUserSid() ?? RememberedSid() ?? LikelyOnlyUserSid();
        if (chosen is null)
        {
            Log.Info("No signed-in user was found, so user folders are not watched yet.");
            return new Target(null, "", new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));
        }

        var profile = ProfilePath(chosen) ?? "";
        var folders = ReadShellFolders(chosen, profile);
        Remember(chosen, folders);
        Log.Info("Protecting the files of user " + chosen + " (" + profile + ").");
        return new Target(chosen, profile, folders);
    }

    private static Dictionary<string, string> ReadShellFolders(string sid, string profile)
    {
        var folders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var cached = LoadRemembered();
        if (cached is not null && string.Equals(cached.Sid, sid, StringComparison.OrdinalIgnoreCase))
        {
            foreach (var pair in cached.Folders)
                folders[pair.Key] = pair.Value;
        }

        try
        {
            using var key = Registry.Users.OpenSubKey(sid + @"\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders");
            if (key is not null)
            {
                foreach (var name in DefaultRelative.Keys)
                {
                    if (key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string raw && raw.Length > 0)
                        folders[name] = Expand(raw, profile);
                }
            }
        }
        catch (Exception ex)
        {
            Log.Error("Could not read the user's folder locations. " + ex.Message);
        }

        foreach (var pair in DefaultRelative)
        {
            if (!folders.ContainsKey(pair.Key) && profile.Length > 0)
                folders[pair.Key] = Path.Combine(profile, pair.Value);
        }

        return folders;
    }

    private static string Expand(string raw, string profile)
    {
        var value = raw.Replace("%USERPROFILE%", profile, StringComparison.OrdinalIgnoreCase);
        return Environment.ExpandEnvironmentVariables(value);
    }

    private static string? ProfilePath(string sid)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid);
            var raw = key?.GetValue("ProfileImagePath") as string;
            return string.IsNullOrWhiteSpace(raw) ? null : Environment.ExpandEnvironmentVariables(raw);
        }
        catch
        {
            return null;
        }
    }

    private static string? ConsoleUserSid()
    {
        try
        {
            var session = WTSGetActiveConsoleSessionId();
            if (session == 0xFFFFFFFF)
                return null;
            var user = QuerySessionString(session, WtsUserName);
            if (string.IsNullOrWhiteSpace(user))
                return null;
            var domain = QuerySessionString(session, WtsDomainName) ?? "";
            var account = new NTAccount(domain.Length > 0 ? domain + "\\" + user : user);
            return ((SecurityIdentifier)account.Translate(typeof(SecurityIdentifier))).Value;
        }
        catch (Exception ex)
        {
            Log.Info("Could not read the console user. " + ex.Message);
            return null;
        }
    }

    /// <summary>With one real local profile, that is the user to protect even before sign-in.</summary>
    private static string? LikelyOnlyUserSid()
    {
        try
        {
            using var list = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
            if (list is null)
                return null;
            var candidates = list.GetSubKeyNames()
                .Where(sid => sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) && !sid.EndsWith(".bak", StringComparison.OrdinalIgnoreCase))
                .Select(sid => (Sid: sid, Path: ProfilePath(sid)))
                .Where(item => item.Path is not null && Directory.Exists(item.Path))
                .Select(item => (item.Sid, Written: SafeWriteTime(Path.Combine(item.Path!, "NTUSER.DAT"))))
                .OrderByDescending(item => item.Written)
                .ToList();
            return candidates.FirstOrDefault().Sid;
        }
        catch
        {
            return null;
        }
    }

    private static DateTime SafeWriteTime(string path)
    {
        try
        {
            return File.GetLastWriteTimeUtc(path);
        }
        catch
        {
            return DateTime.MinValue;
        }
    }

    private sealed class Remembered
    {
        public string Sid { get; set; } = "";
        public Dictionary<string, string> Folders { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    private static string RememberedFile => Path.Combine(AppPaths.Root, "baselines", "protected-user.json");

    private static Remembered? LoadRemembered()
    {
        try
        {
            return File.Exists(RememberedFile) ? JsonSerializer.Deserialize<Remembered>(File.ReadAllText(RememberedFile)) : null;
        }
        catch
        {
            return null;
        }
    }

    private static string? RememberedSid()
    {
        var sid = LoadRemembered()?.Sid;
        return string.IsNullOrWhiteSpace(sid) ? null : sid;
    }

    private static void Remember(string sid, Dictionary<string, string> folders)
    {
        try
        {
            AppPaths.Ensure();
            File.WriteAllText(RememberedFile, JsonSerializer.Serialize(new Remembered { Sid = sid, Folders = folders }, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch
        {
            // Only a cache.
        }
    }

    private static string? KnownFolderPath(Guid id)
    {
        try
        {
            if (SHGetKnownFolderPath(id, 0, IntPtr.Zero, out var pointer) != 0)
                return null;
            try
            {
                return Marshal.PtrToStringUni(pointer);
            }
            finally
            {
                Marshal.FreeCoTaskMem(pointer);
            }
        }
        catch
        {
            return null;
        }
    }

    private const int WtsUserName = 5;
    private const int WtsDomainName = 7;

    private static string? QuerySessionString(uint session, int infoClass)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, session, infoClass, out var buffer, out _))
            return null;
        try
        {
            return Marshal.PtrToStringUni(buffer);
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WTSQuerySessionInformation(IntPtr server, uint sessionId, int infoClass, out IntPtr buffer, out uint bytes);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr memory);

    [DllImport("shell32.dll")]
    private static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid id, uint flags, IntPtr token, out IntPtr path);
}
