using System.Text.Json;
using ServeAndProtect.Core;

namespace ServeAndProtect;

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

    /// <summary>When each of Serve and Protect's own firewall rules was made (rule name to time), for the Quarantine window.</summary>
    public Dictionary<string, DateTimeOffset> FirewallRuleTimes { get; set; } = new();

    /// <summary>Files and threats the user banned in the Quarantine window. Matched by hash; blocked if they come back.</summary>
    public List<BannedRecord> Banned { get; set; } = new();

    /// <summary>Defender detections the user restored through Defender's own restore, so the Quarantine window can say so.</summary>
    public List<string> DefenderRestored { get; set; } = new();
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
            config.FillProgramFolders();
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
            AtomicFile.WriteAllText(AppPaths.ConfigFile, json);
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

    public bool IsTrusted(string? sha256) => TrustList.IsTrusted(Trusted, sha256, null, null);

    /// <summary>
    /// Trusted by hash, or as part of a program the user trusted (same install folder and publisher), so an
    /// update of a trusted program is not asked about again.
    /// </summary>
    public bool IsTrusted(string? sha256, string? path, string? publisher) => TrustList.IsTrusted(Trusted, sha256, path, publisher);

    /// <summary>Gives trusts saved before 0.5.4 their program folder, so they cover the program's updates too.</summary>
    public bool FillProgramFolders() =>
        TrustList.FillProgramFolders(Trusted, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
}
