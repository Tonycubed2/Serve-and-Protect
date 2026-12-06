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

    /// <summary>config.json layout version. 2 = 0.5.0 (service build).</summary>
    public int SchemaVersion { get; set; } = CurrentSchema;

    public const int CurrentSchema = 2;

    private static readonly object SaveGate = new();

    /// <summary>
    /// In the tray of the installed build the service owns config.json. The tray sets this so a window's
    /// Save sends the user's choices to the service instead of overwriting the service's copy.
    /// Returns true when the change was handed over.
    /// </summary>
    public static Func<UserConfig, bool>? SaveRedirect { get; set; }

    public static UserConfig Load()
    {
        AppPaths.Ensure();
        if (!File.Exists(AppPaths.ConfigFile))
            return new UserConfig();

        try
        {
            var config = JsonSerializer.Deserialize<UserConfig>(File.ReadAllText(AppPaths.ConfigFile)) ?? new UserConfig();
            if (config.SchemaVersion < CurrentSchema)
                config.SchemaVersion = CurrentSchema;
            return config;
        }
        catch (JsonException ex)
        {
            Log.Error("Config could not be read. Starting setup again. " + ex.Message);
            return new UserConfig();
        }
    }

    public void Save()
    {
        if (SaveRedirect?.Invoke(this) == true)
            return;
        WriteFile();
    }

    /// <summary>Writes config.json atomically (temp file, then replace).</summary>
    public void WriteFile()
    {
        AppPaths.Ensure();
        lock (SaveGate)
        {
            var json = JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });
            var temp = AppPaths.ConfigFile + ".tmp";
            File.WriteAllText(temp, json);
            File.Move(temp, AppPaths.ConfigFile, overwrite: true);
        }
    }

    public UserSettingsPatch ToPatch() => new()
    {
        FirstRunComplete = FirstRunComplete,
        AlertEmail = AlertEmail,
        Provider = Provider.ToString(),
        OutlookSmtp = OutlookSmtp.ToString(),
        OutlookClientId = OutlookClientId,
        CheckedExecutables = CheckedExecutables.ToList(),
        ControlledFolderAllowedByUser = ControlledFolderAllowedByUser.ToList(),
        ControlledFolderAccessWanted = ControlledFolderAccessWanted,
        RecommendedAsrWanted = RecommendedAsrWanted,
        RecommendedAsrApplied = RecommendedAsrApplied,
        PreviousAsr = PreviousAsr is null ? null : new Dictionary<string, int>(PreviousAsr),
    };

    /// <summary>Copies the user's choices from a tray window. Fields the service owns are untouched.</summary>
    public void Apply(UserSettingsPatch patch)
    {
        FirstRunComplete = patch.FirstRunComplete;
        AlertEmail = patch.AlertEmail ?? "";
        if (Enum.TryParse<MailProvider>(patch.Provider, true, out var provider))
            Provider = provider;
        if (Enum.TryParse<OutlookSmtp>(patch.OutlookSmtp, true, out var smtp))
            OutlookSmtp = smtp;
        OutlookClientId = patch.OutlookClientId;
        CheckedExecutables = (patch.CheckedExecutables ?? new()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        // The service adds its own programs to this list too; keep those.
        var allowed = (patch.ControlledFolderAllowedByUser ?? new()).ToList();
        foreach (var own in GuardEngine.OwnExecutables())
        {
            if (ControlledFolderAllowedByUser.Contains(own, StringComparer.OrdinalIgnoreCase) && !allowed.Contains(own, StringComparer.OrdinalIgnoreCase))
                allowed.Add(own);
        }

        ControlledFolderAllowedByUser = allowed;
        ControlledFolderAccessWanted = patch.ControlledFolderAccessWanted;
        RecommendedAsrWanted = patch.RecommendedAsrWanted;
        RecommendedAsrApplied = patch.RecommendedAsrApplied;
        if (patch.PreviousAsr is not null)
            PreviousAsr ??= new Dictionary<string, int>(patch.PreviousAsr);
    }

    public bool IsTrusted(string? sha256) =>
        !string.IsNullOrWhiteSpace(sha256)
        && Trusted.Any(item => item.Sha256.Equals(sha256, StringComparison.OrdinalIgnoreCase));
}
