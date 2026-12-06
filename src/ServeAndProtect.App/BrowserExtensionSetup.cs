using Microsoft.Win32;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Best automated install path on current Chrome and Edge for Windows:
/// write HKLM ExtensionInstallForcelist after the extension is in the Chrome Web Store
/// and Edge Add-ons. Unpacked folders and --load-extension cannot be force-installed
/// on current browsers. Self-hosted CRX generally needs HTTPS and a managed device.
/// </summary>
internal static class BrowserExtensionSetup
{
    public const string ChromeStoreUpdateUrl = "https://clients2.google.com/service/update2/crx";
    public const string EdgeStoreUpdateUrl = "https://edge.microsoft.com/extensionwebstorebase/v1/crx";

    /// <summary>32-character Chrome Web Store ID. Empty until the listing is published.</summary>
    public const string ChromeStoreId = "";

    /// <summary>Edge Add-ons ID. Empty until the listing is published.</summary>
    public const string EdgeStoreId = "";

    public static bool HasStoreListing =>
        ChromeStoreId.Length == 32 || EdgeStoreId.Length > 0;

    public static string Apply()
    {
        var lines = new List<string>();
        if (!HasStoreListing)
        {
            return "Automatic install in Edge and Chrome starts after this extension is published to the Chrome Web Store and Edge Add-ons. Until then, use Open extension folder and load it unpacked (developer mode). The store package is in the store folder of this program.";
        }

        if (ChromeStoreId.Length == 32)
            lines.Add(WriteForcelist(ChromeForcelist, ChromeStoreId, ChromeStoreUpdateUrl, "Chrome"));
        if (EdgeStoreId.Length > 0)
            lines.Add(WriteForcelist(EdgeForcelist, EdgeStoreId, EdgeStoreUpdateUrl, "Edge"));

        return string.Join(" ", lines) + " Restart each browser so it can finish the install. The browser may say it is managed by this program.";
    }

    private const string ChromeForcelist = @"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist";
    private const string EdgeForcelist = @"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist";

    /// <summary>The policy values this app writes, as "key path|value", so Uninstall removes exactly these.</summary>
    public static IReadOnlyList<string> OwnPolicyEntries()
    {
        var list = new List<string>();
        if (ChromeStoreId.Length == 32)
            list.Add(ChromeForcelist + "|" + ChromeStoreId + ";" + ChromeStoreUpdateUrl);
        if (EdgeStoreId.Length > 0)
            list.Add(EdgeForcelist + "|" + EdgeStoreId + ";" + EdgeStoreUpdateUrl);
        return list;
    }

    /// <summary>Removes one value this app added to a browser policy list; other values stay.</summary>
    public static void RemovePolicy(string entry)
    {
        var split = entry.IndexOf('|');
        if (split <= 0)
            return;
        using var key = Registry.LocalMachine.OpenSubKey(entry[..split], writable: true);
        if (key is null)
            return;
        foreach (var name in key.GetValueNames())
        {
            if (string.Equals(key.GetValue(name) as string, entry[(split + 1)..], StringComparison.OrdinalIgnoreCase))
                key.DeleteValue(name, throwOnMissingValue: false);
        }
    }

    public static void OpenFallbackFolder()
    {
        if (Directory.Exists(AppPaths.ExtensionDirectory))
            Process.Start(new ProcessStartInfo("explorer.exe", AppPaths.ExtensionDirectory) { UseShellExecute = true });
    }

    private static string WriteForcelist(string keyPath, string extensionId, string updateUrl, string browser)
    {
        try
        {
            using var key = Registry.LocalMachine.CreateSubKey(keyPath, writable: true);
            if (key is null)
                return "Could not open the " + browser + " policy key.";

            var entry = extensionId + ";" + updateUrl;
            string? existingName = null;
            foreach (var name in key.GetValueNames())
            {
                if (string.Equals(key.GetValue(name) as string, entry, StringComparison.OrdinalIgnoreCase))
                {
                    existingName = name;
                    break;
                }
            }

            if (existingName is null)
            {
                var next = 1;
                while (key.GetValue(next.ToString()) is not null)
                    next++;
                key.SetValue(next.ToString(), entry, RegistryValueKind.String);
            }

            return "The " + browser + " install policy is in place.";
        }
        catch (Exception ex)
        {
            Log.Error("Could not write the " + browser + " extension policy. " + ex);
            return "Could not write the " + browser + " extension policy. " + ex.Message;
        }
    }
}
