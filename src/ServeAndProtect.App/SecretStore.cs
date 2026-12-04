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

    public static bool HasAiKey(AiProvider provider) => File.Exists(AiKeyPath(provider));

    public static void SaveAiKey(AiProvider provider, string key)
    {
        if (string.IsNullOrWhiteSpace(key))
            throw new ArgumentException("An API key is required.", nameof(key));

        AppPaths.Ensure();
        var bytes = Encoding.UTF8.GetBytes(key.Trim());
        try
        {
            var protectedBytes = ProtectedData.Protect(bytes, EntropyFor(provider), DataProtectionScope.CurrentUser);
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

        var bytes = ProtectedData.Unprotect(File.ReadAllBytes(path), EntropyFor(provider), DataProtectionScope.CurrentUser);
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
