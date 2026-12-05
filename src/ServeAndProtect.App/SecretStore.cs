using System.Security.Cryptography;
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
                try
                {
                    var check = ProtectedData.Unprotect(stored, entropy, DataProtectionScope.LocalMachine);
                    CryptographicOperations.ZeroMemory(check);
                    continue;
                }
                catch (CryptographicException)
                {
                    // Not machine scope yet.
                }

                if (UserScope.IsSystem)
                    continue;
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

    /// <summary>Limits the secrets folder to SYSTEM and Administrators, without inheritance from ProgramData.</summary>
    public static void SecureFolder()
    {
        try
        {
            AppPaths.Ensure();
            var info = new DirectoryInfo(AppPaths.SecretsDir);
            var security = new System.Security.AccessControl.DirectorySecurity();
            security.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
            info.SetAccessControl(security);
        }
        catch (Exception ex)
        {
            Log.Error("Could not limit access to the secrets folder. " + ex.Message);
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
