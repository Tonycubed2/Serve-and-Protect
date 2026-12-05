using System.Text.Json;
using ServeAndProtect.Core;

namespace ServeAndProtect;

public sealed class TrustedProgramRecord
{
    public string Sha256 { get; set; } = "";
    public string Path { get; set; } = "";
    public string? Publisher { get; set; }
    public string DisplayName { get; set; } = "";
    public DateTimeOffset TrustedAt { get; set; }
}

public sealed class DnsNicBaseline
{
    public string InterfaceName { get; set; } = "";
    public bool Dhcp { get; set; }
    public List<string> Addresses { get; set; } = new();
}

/// <summary>
/// Settings that are safe to store as JSON. Passwords and refresh tokens are not fields here.
/// </summary>
public sealed class UserConfig
{
    public bool FirstRunComplete { get; set; }
    public string AlertEmail { get; set; } = "";
    public MailProvider Provider { get; set; } = MailProvider.Gmail;
    public OutlookSmtp OutlookSmtp { get; set; } = OutlookSmtp.Personal;
    public string? OutlookClientId { get; set; }
    public List<string> CheckedExecutables { get; set; } = new();
    public List<TrustedProgramRecord> Trusted { get; set; } = new();
    public List<DnsNicBaseline> DnsBaselines { get; set; } = new();
    public int DnsBaselineVersion { get; set; }
    public int? PreviousControlledFolderAccess { get; set; }
    public List<string> FirewallRuleNames { get; set; } = new();
    public List<string> ControlledFolderAllowed { get; set; } = new();

    /// <summary>Programs the user allowed through Controlled Folder Access for good. Never removed when a game closes.</summary>
    public List<string> ControlledFolderAllowedByUser { get; set; } = new();

    /// <summary>Temporary Defender exclusions Serve and Protect added itself, as "Process|path". The exclusion guard leaves these alone.</summary>
    public List<string> OwnDefenderExclusions { get; set; } = new();

    public bool ControlledFolderAccessWanted { get; set; } = true;
    public bool RecommendedAsrWanted { get; set; } = true;
    public bool RecommendedAsrApplied { get; set; }

    /// <summary>ASR modes before Serve and Protect changed them, restored by Uninstall.</summary>
    public Dictionary<string, int>? PreviousAsr { get; set; }

    public static UserConfig Load()
    {
        AppPaths.Ensure();
        if (!File.Exists(AppPaths.ConfigFile))
            return new UserConfig();

        try
        {
            return JsonSerializer.Deserialize<UserConfig>(File.ReadAllText(AppPaths.ConfigFile)) ?? new UserConfig();
        }
        catch (JsonException ex)
        {
            Log.Error("Config could not be read. Starting setup again. " + ex.Message);
            return new UserConfig();
        }
    }

    public void Save()
    {
        AppPaths.Ensure();
        var json = JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(AppPaths.ConfigFile, json);
    }

    public bool IsTrusted(string? sha256) =>
        !string.IsNullOrWhiteSpace(sha256)
        && Trusted.Any(item => item.Sha256.Equals(sha256, StringComparison.OrdinalIgnoreCase));
}
