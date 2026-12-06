using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class SecretStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("ServeAndProtect.v1");

    public static void SaveGmailAppPassword(string password)
    {
        AppPaths.Ensure();
        var bytes = Encoding.UTF8.GetBytes(password);
        try
        {
            File.WriteAllBytes(AppPaths.GmailSecret, Protect(bytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static string? LoadGmailAppPassword()
    {
        if (!File.Exists(AppPaths.GmailSecret))
            return null;

        var protectedBytes = File.ReadAllBytes(AppPaths.GmailSecret);
        var bytes = Unprotect(protectedBytes);
        try
        {
            return Encoding.UTF8.GetString(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>
    /// Mail secrets (Gmail app password, Outlook token cache) are read by the service, which runs as
    /// LocalSystem, so they are protected for this computer rather than one Windows account. The
    /// secrets folder is limited to SYSTEM and Administrators (see <see cref="SecureFolder"/>).
    /// </summary>
    public static byte[] Protect(byte[] plain) =>
        ProtectedData.Protect(plain, Entropy, DataProtectionScope.LocalMachine);

    /// <summary>Reads machine-scope secrets, and the per-user secrets written by 0.4.x.</summary>
    public static byte[] Unprotect(byte[] protectedBytes)
    {
        RequireReadable(protectedBytes, "The saved mail sign-in");
        try
        {
            return ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.LocalMachine);
        }
        catch (CryptographicException)
        {
            return ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser);
        }
    }

    /// <summary>
    /// The service (LocalSystem) cannot read a secret protected for one Windows account. Windows then fails
    /// with "The system cannot find the path specified", which says nothing useful, so say what to do.
    /// </summary>
    internal static void RequireReadable(byte[] stored, string what)
    {
        if (UserScope.IsSystem && DpapiBlob.LooksLikeBlob(stored) && !DpapiBlob.IsMachineScope(stored))
            throw new InvalidOperationException(what + " can only be read by the Windows account that saved it, so the service cannot use it. Open the Serve and Protect tray icon once (it fixes this by itself), or enter it again.");
    }

    /// <summary>
    /// 0.4.x protected mail secrets for the signed-in user, which the service cannot read. Run as that
    /// user (the tray or the installer) to re-protect them for this computer.
    /// </summary>
    public static void MigrateSecrets()
    {
        var files = new List<(string Path, byte[] Entropy)> { (AppPaths.GmailSecret, Entropy), (AppPaths.MsalCache, Entropy) };
        files.AddRange(AiProviderCatalog.All.Select(provider => (AiKeyPath(provider), EntropyFor(provider))));
        foreach (var (path, entropy) in files)
        {
            try
            {
                if (!File.Exists(path))
                    continue;
                var stored = File.ReadAllBytes(path);
                // Asking for LocalMachine scope does not prove the scope: the user's own process can still
                // unprotect a blob made for that user. The blob's flags say who can read it.
                if (DpapiBlob.IsMachineScope(stored))
                    continue;

                if (UserScope.IsSystem)
                {
                    Log.Info(Path.GetFileName(path) + " can only be read by the Windows account that saved it. The tray icon moves it to computer-wide protection when it starts.");
                    continue;
                }
                var plain = ProtectedData.Unprotect(stored, entropy, DataProtectionScope.CurrentUser);
                try
                {
                    File.WriteAllBytes(path, ProtectedData.Protect(plain, entropy, DataProtectionScope.LocalMachine));
                    Log.Info("Moved " + Path.GetFileName(path) + " to computer-wide protection so the service can send alerts.");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plain);
                }
            }
            catch (Exception ex)
            {
                Log.Error("Could not move " + Path.GetFileName(path) + " to computer-wide protection. Enter it again in Alert email. " + ex.Message);
            }
        }
    }

    /// <summary>
    /// Limits the secrets folder to SYSTEM, Administrators, and (when this process is a signed-in
    /// user) that user, so the non-elevated tray can still read and write keys. Inheritance from
    /// ProgramData is disabled.
    /// </summary>
    public static void SecureFolder()
    {
        try
        {
            AppPaths.Ensure();
            var user = CurrentUserSid();
            if (user is null)
                return; // Running as SYSTEM: leave the signed-in user's ACE in place.
            var info = new DirectoryInfo(AppPaths.SecretsDir);
            var security = new System.Security.AccessControl.DirectorySecurity();
            security.SetSecurityDescriptorSddlForm(DataFolderAcl.SecretsSddl(user));
            info.SetAccessControl(security);
        }
        catch (Exception ex)
        {
            Log.Error("Could not limit access to the secrets folder. " + ex.Message);
        }
    }

    /// <summary>The signed-in user's SID, or null when running as SYSTEM (the service must not replace the ACL with only itself).</summary>
    public static string? CurrentUserSid()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (identity.User is null)
                return null;
            if (identity.User.IsWellKnown(WellKnownSidType.LocalSystemSid)
                || identity.User.IsWellKnown(WellKnownSidType.LocalServiceSid)
                || identity.User.IsWellKnown(WellKnownSidType.NetworkServiceSid))
                return null;
            return identity.User.Value;
        }
        catch
        {
            return null;
        }
    }

    public static bool HasAiKey(AiProvider provider) => File.Exists(AiKeyPath(provider));

    public static void SaveAiKey(AiProvider provider, string key)
    {
        if (string.IsNullOrWhiteSpace(key))
            throw new ArgumentException("An API key is required.", nameof(key));

        AppPaths.Ensure();
        var bytes = Encoding.UTF8.GetBytes(key.Trim());
        try
        {
            // Machine scope: the service uses the key for AI auto-vet when nobody is signed in.
            var protectedBytes = ProtectedData.Protect(bytes, EntropyFor(provider), DataProtectionScope.LocalMachine);
            File.WriteAllBytes(AiKeyPath(provider), protectedBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static string? LoadAiKey(AiProvider provider)
    {
        var path = AiKeyPath(provider);
        if (!File.Exists(path))
            return null;

        var stored = File.ReadAllBytes(path);
        RequireReadable(stored, "The saved " + AiProviderCatalog.DisplayName(provider) + " API key");
        byte[] bytes;
        try
        {
            bytes = ProtectedData.Unprotect(stored, EntropyFor(provider), DataProtectionScope.LocalMachine);
        }
        catch (CryptographicException)
        {
            bytes = ProtectedData.Unprotect(stored, EntropyFor(provider), DataProtectionScope.CurrentUser);
        }

        try
        {
            return Encoding.UTF8.GetString(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static void ClearAiKey(AiProvider provider)
    {
        var path = AiKeyPath(provider);
        if (File.Exists(path))
            File.Delete(path);
    }

    private static string AiKeyPath(AiProvider provider) =>
        Path.Combine(AppPaths.SecretsDir, "ai-" + provider.ToString().ToLowerInvariant() + ".bin");

    private static byte[] EntropyFor(AiProvider provider) =>
        Encoding.UTF8.GetBytes("ServeAndProtect.Ai." + provider.ToString());
}
