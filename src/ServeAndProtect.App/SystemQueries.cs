using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using Microsoft.Win32;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>Windows readers and actions for the system guards. Rule logic lives in ServeAndProtect.Core.</summary>
internal static class SystemQueries
{
    // ---------- Startup folders ----------

    public static IEnumerable<string> StartupFolders()
    {
        yield return UserScope.Folder(Environment.SpecialFolder.Startup);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
    }

    public static List<GuardItem> ReadStartupFolderItems()
    {
        var list = new List<GuardItem>();
        foreach (var folder in StartupFolders())
        {
            if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder))
                continue;
            try
            {
                foreach (var file in Directory.GetFiles(folder))
                {
                    if (StartupEntryGuard.IsIgnoredFolderFile(file))
                        continue;
                    var info = new FileInfo(file);
                    list.Add(StartupEntryGuard.FolderItem(file, info.Length, info.LastWriteTimeUtc));
                }
            }
            catch (Exception ex)
            {
                Log.Error("Could not read " + folder + ". " + ex.Message);
            }
        }

        return list;
    }

    public static List<GuardItem> ReadStartupItems()
    {
        var list = RegistryGuard.ReadRunValues().Select(pair => StartupEntryGuard.RegistryItem(pair.Key, pair.Value)).ToList();
        list.AddRange(ReadStartupFolderItems());
        return list;
    }

    public static QuarantineRecord? QuarantineStartup(GuardItem item, string reason)
    {
        if (StartupEntryGuard.IsFolderId(item.Key))
        {
            var path = StartupEntryGuard.FolderPath(item.Key);
            if (!File.Exists(path))
                return null;
            var target = QuarantineStore.NewFilePath(path);
            File.Move(path, target);
            var record = new QuarantineRecord { Kind = GuardKind.StartupEntries, Key = item.Key, Name = item.Name, Data = path, FilePath = target, Extra = reason };
            QuarantineStore.Add(record);
            return record;
        }

        if (StartupEntryGuard.IsWinlogon(item.Key))
            return null;
        var registryRecord = new QuarantineRecord { Kind = GuardKind.StartupEntries, Key = item.Key, Name = item.Name, Data = item.Detail, Extra = reason };
        QuarantineStore.Add(registryRecord);
        RegistryGuard.DeleteRunValue(item.Key);
        return registryRecord;
    }

    // ---------- Services ----------

    public static List<ServiceInfo> ReadServices()
    {
        var list = new List<ServiceInfo>();
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        if (key is null)
            return list;
        foreach (var name in key.GetSubKeyNames())
        {
            try
            {
                using var sub = key.OpenSubKey(name);
                if (sub?.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string image)
                    continue;
                var start = sub.GetValue("Start") is int s ? s : -1;
                var type = sub.GetValue("Type") is int t ? t : 0;
                var display = sub.GetValue("DisplayName") as string;
                if (display is not null && display.StartsWith('@'))
                    display = null;
                list.Add(new ServiceInfo(name, image, start, type, display));
            }
            catch (Exception ex)
            {
                Log.Error("Could not read service " + name + ". " + ex.Message);
            }
        }

        return list;
    }

    public static bool DisableService(string name)
    {
        if (!ServiceGuard.IsSafeToDisable(name))
            return false;
        WindowsCommand.Run("sc.exe", new[] { "stop", name });
        var result = WindowsCommand.Run("sc.exe", new[] { "config", name, "start=", "disabled" });
        return result.Code == 0;
    }

    public static void SetServiceStart(string name, int start)
    {
        if (!InstallUndoPlanner.IsSafeServiceName(name))
            return;
        var mode = start switch
        {
            0 => "boot",
            1 => "system",
            2 => "auto",
            3 => "demand",
            _ => "disabled",
        };
        WindowsCommand.Run("sc.exe", new[] { "config", name, "start=", mode });
        if (start == 2)
            WindowsCommand.Run("sc.exe", new[] { "start", name });
    }

    // ---------- Accounts ----------

    public static string CurrentUserSid()
    {
        try
        {
            return UserScope.CurrentSid ?? WindowsIdentity.GetCurrent().User?.Value ?? "";
        }
        catch
        {
            return "";
        }
    }

    /// <summary>One PowerShell call for local users and Administrators members. Admins are null when they could not be read.</summary>
    public static (IReadOnlyList<LocalAccountInfo> Users, IReadOnlyList<AdminMemberInfo>? Admins) ReadAccounts()
    {
        var result = WindowsCommand.PowerShell(
            "Get-LocalUser | ForEach-Object { 'U|' + $_.Name + '|' + $_.Enabled + '|' + $_.SID.Value }; "
            + "try { Get-LocalGroupMember -SID " + AccountGuard.AdministratorsSid + " -ErrorAction Stop | ForEach-Object { 'A|' + $_.Name + '|' + $_.SID.Value + '|' + $_.PrincipalSource } } "
            + "catch { 'AERR|' + $_.Exception.Message }");
        var lines = (result.StdOut ?? "").Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n').Select(line => line.Trim()).ToList();
        var users = AccountGuard.ParseUsers(string.Join("\n", lines.Where(line => line.StartsWith("U|", StringComparison.Ordinal)).Select(line => line[2..])));
        var error = lines.FirstOrDefault(line => line.StartsWith("AERR|", StringComparison.Ordinal));
        if (error is not null)
        {
            // Get-LocalGroupMember fails when the group holds a deleted account. Do not guess.
            Log.Error("Administrators could not be read. " + error[5..]);
            return (users, null);
        }

        var admins = AccountGuard.ParseAdmins(string.Join("\n", lines.Where(line => line.StartsWith("A|", StringComparison.Ordinal)).Select(line => line[2..])));
        return (users, admins);
    }

    public static bool SetUserEnabled(string sid, bool enabled)
    {
        if (!AccountGuard.IsSafeSid(sid) || AccountGuard.IsBuiltIn(sid) || sid.Equals(CurrentUserSid(), StringComparison.OrdinalIgnoreCase))
            return false;
        var verb = enabled ? "Enable-LocalUser" : "Disable-LocalUser";
        return WindowsCommand.PowerShell(verb + " -SID " + PowerShellLiteral.SingleQuote(sid)).Code == 0;
    }

    public static bool RemoveAdmin(string sid)
    {
        if (!AccountGuard.IsSafeSid(sid) || AccountGuard.IsBuiltIn(sid) || sid.Equals(CurrentUserSid(), StringComparison.OrdinalIgnoreCase))
            return false;
        return WindowsCommand.PowerShell("Remove-LocalGroupMember -SID " + AccountGuard.AdministratorsSid + " -Member " + PowerShellLiteral.SingleQuote(sid)).Code == 0;
    }

    public static bool AddAdmin(string sid)
    {
        if (!AccountGuard.IsSafeSid(sid))
            return false;
        return WindowsCommand.PowerShell("Add-LocalGroupMember -SID " + AccountGuard.AdministratorsSid + " -Member " + PowerShellLiteral.SingleQuote(sid)).Code == 0;
    }

    // ---------- Defender ----------

    /// <summary>One PowerShell call for exclusions and watched preferences. Null parts could not be read.</summary>
    public static (IReadOnlyList<DefenderExclusion>? Exclusions, Dictionary<string, string>? Preferences) ReadDefender()
    {
        var result = WindowsCommand.PowerShell(DefenderGuard.ReadExclusionsScript + "; " + DefenderGuard.ReadPreferencesScript);
        if (result.Code != 0)
            return (null, null);
        var prefs = DefenderGuard.ParsePreferences(result.StdOut);
        return (DefenderGuard.ParseExclusions(result.StdOut), prefs.Count == 0 ? null : prefs);
    }

    public static IReadOnlyList<DefenderExclusion>? ReadExclusions() => ReadDefender().Exclusions;

    public static Dictionary<string, string>? ReadDefenderPreferences() => ReadDefender().Preferences;

    public static bool RemoveExclusion(DefenderExclusion exclusion) =>
        WindowsCommand.PowerShell(DefenderGuard.RemoveExclusionCommand(exclusion)).Code == 0;

    public static bool AddExclusion(DefenderExclusion exclusion) =>
        WindowsCommand.PowerShell(DefenderGuard.AddExclusionCommand(exclusion)).Code == 0;

    public static bool? ReadTamperProtection()
    {
        var flag = DefenderGuard.ParseBool(WindowsCommand.PowerShell(DefenderGuard.ReadTamperScript).StdOut);
        return DefenderGuard.InterpretTamper(flag, ReadTamperRegistry());
    }

    public static int? ReadTamperRegistry()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Features");
            var raw = key?.GetValue("TamperProtection");
            if (raw is int number)
                return number;
            if (raw is uint unsigned)
                return unchecked((int)unsigned);
        }
        catch (Exception ex)
        {
            Log.Error("Tamper Protection registry could not be read. " + ex.Message);
        }

        return null;
    }

    public static Dictionary<string, AsrMode> ReadAsr() =>
        AsrRules.ParseState(WindowsCommand.PowerShell(AsrRules.ReadScript).StdOut);

    public static CommandResult SetAsr(string id, AsrMode mode) =>
        WindowsCommand.PowerShell(AsrRules.SetCommand(id, mode));

    public static IReadOnlyList<DefenderEvent> ReadDefenderEvents(IEnumerable<int> ids, int max) =>
        AsrRules.ParseEvents(WindowsCommand.PowerShell(AsrRules.EventScript(ids, max)).StdOut);

    public static (IReadOnlyList<string> Folders, IReadOnlyList<string> Allowed) ReadControlledFolders() =>
        ControlledFolderAccess.ParseFolders(WindowsCommand.PowerShell(ControlledFolderAccess.ReadFoldersScript).StdOut);

    // ---------- Root certificates ----------

    public static List<RootCertificateInfo> ReadRootCertificates()
    {
        var list = new List<RootCertificateInfo>();
        foreach (var location in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
        {
            if (location == StoreLocation.CurrentUser && UserScope.IsSystem)
            {
                list.AddRange(ReadUserRootsFromRegistry());
                continue;
            }

            try
            {
                // The logical Root store also shows Microsoft's root program (AuthRoot), which Windows
                // updates by itself, and for CurrentUser it repeats the machine roots. Only the real
                // Root physical store in the registry is watched.
                var physical = PhysicalRootThumbprints(location);
                using var store = new X509Store(StoreName.Root, location);
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                foreach (var cert in store.Certificates)
                {
                    if (physical.Contains(cert.Thumbprint))
                        list.Add(new RootCertificateInfo(location.ToString(), cert.Thumbprint, cert.Subject, cert.Issuer, cert.NotAfter));
                    cert.Dispose();
                }
            }
            catch (Exception ex)
            {
                Log.Error("Could not read the " + location + " root store. " + ex.Message);
            }
        }

        return list;
    }

    private const string UserRootPath = @"Software\Microsoft\SystemCertificates\Root\Certificates";

    /// <summary>
    /// The service runs as LocalSystem, so the signed-in user's Root store is read from their hive.
    /// Each certificate is a "Blob" of property records; property 32 holds the encoded certificate.
    /// </summary>
    private static List<RootCertificateInfo> ReadUserRootsFromRegistry()
    {
        var list = new List<RootCertificateInfo>();
        try
        {
            using var key = UserScope.OpenCurrentUser(UserRootPath);
            if (key is null)
                return list;
            foreach (var thumbprint in key.GetSubKeyNames())
            {
                using var item = key.OpenSubKey(thumbprint);
                if (item?.GetValue("Blob") is not byte[] blob || CertificateFromBlob(blob) is not byte[] der)
                    continue;
                using var cert = new X509Certificate2(der);
                list.Add(new RootCertificateInfo(StoreLocation.CurrentUser.ToString(), cert.Thumbprint, cert.Subject, cert.Issuer, cert.NotAfter));
            }
        }
        catch (Exception ex)
        {
            Log.Error("Could not read the signed-in user's root store. " + ex.Message);
        }

        return list;
    }

    internal static byte[]? CertificateFromBlob(byte[] blob)
    {
        var offset = 0;
        while (offset + 12 <= blob.Length)
        {
            var id = BitConverter.ToInt32(blob, offset);
            var length = BitConverter.ToInt32(blob, offset + 8);
            offset += 12;
            if (length < 0 || offset + length > blob.Length)
                return null;
            if (id == 32)
                return blob.AsSpan(offset, length).ToArray();
            offset += length;
        }

        return null;
    }

    internal static byte[] BlobFromCertificate(byte[] der)
    {
        var blob = new byte[12 + der.Length];
        BitConverter.GetBytes(32).CopyTo(blob, 0);
        BitConverter.GetBytes(1).CopyTo(blob, 4);
        BitConverter.GetBytes(der.Length).CopyTo(blob, 8);
        der.CopyTo(blob, 12);
        return blob;
    }

    private static HashSet<string> PhysicalRootThumbprints(StoreLocation location)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var root = location == StoreLocation.CurrentUser ? Registry.CurrentUser : Registry.LocalMachine;
        using var key = root.OpenSubKey(location == StoreLocation.CurrentUser
            ? @"Software\Microsoft\SystemCertificates\Root\Certificates"
            : @"SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates");
        if (key is null)
            return set;
        foreach (var name in key.GetSubKeyNames())
            set.Add(name);
        return set;
    }

    /// <summary>
    /// Copies the certificate to quarantine, then removes it. CurrentUser roots are removed through
    /// the registry because the certificate API shows a confirmation box for that store.
    /// </summary>
    public static QuarantineRecord? QuarantineRoot(GuardItem item)
    {
        var (storeName, thumbprint) = RootCertificateGuard.ParseKey(item.Key);
        if (!RootCertificateGuard.IsSafeThumbprint(thumbprint))
            return null;
        var location = storeName == "CurrentUser" ? StoreLocation.CurrentUser : StoreLocation.LocalMachine;
        if (location == StoreLocation.CurrentUser && UserScope.IsSystem)
            return QuarantineUserRootFromRegistry(item, storeName, thumbprint);
        using var store = new X509Store(StoreName.Root, location);
        store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
        var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
        if (found.Count == 0)
            return null;
        var cert = found[0];
        var file = Path.Combine(AppPaths.Quarantine, storeName + "-" + thumbprint.ToUpperInvariant() + ".cer");
        File.WriteAllBytes(file, cert.Export(X509ContentType.Cert));
        var record = new QuarantineRecord { Kind = GuardKind.RootCertificates, Key = item.Key, Name = item.Name, Data = item.Detail, FilePath = file };
        QuarantineStore.Add(record);
        if (location == StoreLocation.CurrentUser)
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\SystemCertificates\Root\Certificates", writable: true);
            key?.DeleteSubKeyTree(thumbprint.ToUpperInvariant(), throwOnMissingSubKey: false);
        }
        else
        {
            store.Remove(cert);
        }

        return record;
    }

    private static QuarantineRecord? QuarantineUserRootFromRegistry(GuardItem item, string storeName, string thumbprint)
    {
        using var key = UserScope.OpenCurrentUser(UserRootPath, writable: true);
        using var entry = key?.OpenSubKey(thumbprint.ToUpperInvariant());
        if (entry?.GetValue("Blob") is not byte[] blob || CertificateFromBlob(blob) is not byte[] der)
            return null;
        var file = Path.Combine(AppPaths.Quarantine, storeName + "-" + thumbprint.ToUpperInvariant() + ".cer");
        File.WriteAllBytes(file, der);
        var record = new QuarantineRecord { Kind = GuardKind.RootCertificates, Key = item.Key, Name = item.Name, Data = item.Detail, FilePath = file };
        QuarantineStore.Add(record);
        entry.Dispose();
        key!.DeleteSubKeyTree(thumbprint.ToUpperInvariant(), throwOnMissingSubKey: false);
        return record;
    }

    public static void RestoreRoot(QuarantineRecord record)
    {
        if (record.FilePath is null || !File.Exists(record.FilePath))
            return;
        var (storeName, _) = RootCertificateGuard.ParseKey(record.Key);
        var location = storeName == "CurrentUser" ? StoreLocation.CurrentUser : StoreLocation.LocalMachine;
        if (location == StoreLocation.CurrentUser && UserScope.IsSystem)
        {
            var der = File.ReadAllBytes(record.FilePath);
            using var parsed = new X509Certificate2(der);
            using var key = UserScope.OpenCurrentUser(UserRootPath + "\\" + parsed.Thumbprint.ToUpperInvariant(), writable: true);
            key?.SetValue("Blob", BlobFromCertificate(der), RegistryValueKind.Binary);
            return;
        }

        using var cert = new X509Certificate2(record.FilePath);
        using var store = new X509Store(StoreName.Root, location);
        store.Open(OpenFlags.ReadWrite);
        store.Add(cert);
    }

    // ---------- IFEO ----------

    public static List<GuardItem> ReadIfeoItems()
    {
        var list = new List<GuardItem>();
        foreach (var root in new[] { IfeoGuard.IfeoPath, IfeoGuard.IfeoWowPath, IfeoGuard.SilentExitPath })
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
                using var key = baseKey.OpenSubKey(root);
                if (key is null)
                    continue;
                foreach (var program in key.GetSubKeyNames())
                {
                    using var sub = key.OpenSubKey(program);
                    if (sub is null)
                        continue;
                    foreach (var value in sub.GetValueNames())
                    {
                        if (!IfeoGuard.IsWatchedValue(root, value))
                            continue;
                        list.Add(IfeoGuard.ToItem(root, program, value, sub.GetValue(value)?.ToString() ?? ""));
                    }
                }
            }
            catch (Exception ex)
            {
                Log.Error("Could not read " + root + ". " + ex.Message);
            }
        }

        return list;
    }

    public static QuarantineRecord? QuarantineIfeo(GuardItem item)
    {
        var (root, program, value) = IfeoGuard.ParseKey(item.Key);
        if (!IfeoGuard.IsKnownRoot(root) || !IfeoGuard.IsSafeProgramName(program))
            return null;
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.OpenSubKey(root + "\\" + program, writable: true);
        if (key is null)
            return null;
        var kind = key.GetValueKind(value);
        var data = key.GetValue(value, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        var record = new QuarantineRecord
        {
            Kind = GuardKind.DebuggerHijack,
            Key = item.Key,
            Name = item.Name,
            Data = data?.ToString(),
            Extra = kind.ToString(),
        };
        QuarantineStore.Add(record);
        key.DeleteValue(value, throwOnMissingValue: false);
        return record;
    }

    public static void RestoreIfeo(QuarantineRecord record)
    {
        var (root, program, value) = IfeoGuard.ParseKey(record.Key);
        if (!IfeoGuard.IsKnownRoot(root) || !IfeoGuard.IsSafeProgramName(program))
            return;
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.CreateSubKey(root + "\\" + program, writable: true);
        var kind = Enum.TryParse<RegistryValueKind>(record.Extra, out var parsed) ? parsed : RegistryValueKind.String;
        object data = kind == RegistryValueKind.DWord && int.TryParse(record.Data, out var number) ? number : record.Data ?? "";
        key.SetValue(value, data, kind == RegistryValueKind.DWord && data is int ? RegistryValueKind.DWord : RegistryValueKind.String);
    }

    // ---------- Browser extensions ----------

    public static List<BrowserExtensionInfo> ReadBrowserExtensions()
    {
        var list = new List<BrowserExtensionInfo>();
        var local = UserScope.Folder(Environment.SpecialFolder.LocalApplicationData);
        var roaming = UserScope.Folder(Environment.SpecialFolder.ApplicationData);
        ReadChromium("Chrome", Path.Combine(local, "Google", "Chrome", "User Data"), list);
        ReadChromium("Edge", Path.Combine(local, "Microsoft", "Edge", "User Data"), list);
        ReadChromium("Brave", Path.Combine(local, "BraveSoftware", "Brave-Browser", "User Data"), list);
        var firefox = Path.Combine(roaming, "Mozilla", "Firefox", "Profiles");
        if (Directory.Exists(firefox))
        {
            foreach (var profile in SafeDirectories(firefox))
            {
                var file = Path.Combine(profile, "extensions.json");
                if (!File.Exists(file))
                    continue;
                try
                {
                    list.AddRange(BrowserExtensionGuard.ParseFirefox(ReadShared(file), Path.GetFileName(profile)));
                }
                catch (Exception ex)
                {
                    Log.Error("Could not read " + file + ". " + ex.Message);
                }
            }
        }

        return list;
    }

    private static void ReadChromium(string browser, string userData, List<BrowserExtensionInfo> list)
    {
        if (!Directory.Exists(userData))
            return;
        foreach (var profile in SafeDirectories(userData))
        {
            var extensions = Path.Combine(profile, "Extensions");
            if (!Directory.Exists(extensions))
                continue;
            foreach (var extension in SafeDirectories(extensions))
            {
                var id = Path.GetFileName(extension);
                if (!BrowserExtensionGuard.IsChromiumId(id))
                    continue;
                var version = SafeDirectories(extension).OrderByDescending(path => path, StringComparer.OrdinalIgnoreCase).FirstOrDefault();
                string? name = null;
                string? versionText = null;
                if (version is not null)
                {
                    var manifest = Path.Combine(version, "manifest.json");
                    if (File.Exists(manifest))
                    {
                        var parsed = BrowserExtensionGuard.ParseChromiumManifest(ReadShared(manifest));
                        name = parsed.Name;
                        versionText = parsed.Version;
                        var messageKey = BrowserExtensionGuard.MessageKey(name);
                        if (messageKey is not null)
                        {
                            var messages = Path.Combine(version, "_locales", parsed.DefaultLocale ?? "en", "messages.json");
                            name = File.Exists(messages) ? BrowserExtensionGuard.LookupMessage(ReadShared(messages), messageKey) : null;
                        }
                    }
                }

                list.Add(new BrowserExtensionInfo(browser, Path.GetFileName(profile), id, name ?? id, versionText));
            }
        }
    }

    private static IEnumerable<string> SafeDirectories(string path)
    {
        try
        {
            return Directory.GetDirectories(path);
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    private static string ReadShared(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    // ---------- Run box history ----------

    public static Dictionary<string, string> ReadRunMru()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var key = UserScope.OpenCurrentUser(@"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU");
            if (key is null)
                return map;
            foreach (var name in key.GetValueNames())
            {
                if (name.Equals("MRUList", StringComparison.OrdinalIgnoreCase))
                    continue;
                map[name] = key.GetValue(name)?.ToString() ?? "";
            }
        }
        catch (Exception ex)
        {
            Log.Error("Could not read the Run box history. " + ex.Message);
        }

        return map;
    }

    // ---------- Recovery ----------

    public static RecoveryState ReadRecoveryState()
    {
        var bcd = RecoveryGuard.ParseBcd(WindowsCommand.Run("bcdedit.exe", new[] { "/enum", "{current}" }).StdOut);
        var winre = RecoveryGuard.ParseReagent(WindowsCommand.Run("reagentc.exe", new[] { "/info" }).StdOut);
        return new RecoveryState(bcd.RecoveryEnabled, bcd.IgnoresFailures, winre);
    }

    public static void Repair(RecoveryTamper tamper)
    {
        foreach (var (file, args) in RecoveryGuard.RepairCommands(tamper))
        {
            var result = WindowsCommand.Run(file, args);
            Log.Info("Recovery repair " + file + " " + string.Join(" ", args) + " exit " + result.Code);
        }
    }

    // ---------- Backups ----------

    public static DateTimeOffset? ReadLastRestorePoint()
    {
        var text = WindowsCommand.PowerShell(BackupReminder.LastRestorePointScript).StdOut.Trim();
        return DateTimeOffset.TryParse(text, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeLocal, out var time) ? time : null;
    }

    /// <summary>File History keeps its settings in Config1.xml once it has been turned on.</summary>
    public static bool? ReadFileHistoryOn()
    {
        try
        {
            var folder = Path.Combine(UserScope.Folder(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "Windows", "FileHistory", "Configuration");
            if (!Directory.Exists(folder))
                return false;
            return Directory.GetFiles(folder, "Config*.xml").Length > 0;
        }
        catch
        {
            return null;
        }
    }
}
