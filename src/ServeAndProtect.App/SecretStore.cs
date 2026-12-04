using System.Security.Cryptography;
using System.Text;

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
            var protectedBytes = ProtectedData.Protect(bytes, Entropy, DataProtectionScope.CurrentUser);
            File.WriteAllBytes(AppPaths.GmailSecret, protectedBytes);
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
        var bytes = ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser);
        try
        {
            return Encoding.UTF8.GetString(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static byte[] Protect(byte[] plain) =>
        ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser);

    public static byte[] Unprotect(byte[] protectedBytes) =>
        ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser);
}
