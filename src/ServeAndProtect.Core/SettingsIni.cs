using System.Globalization;
using System.Text;

namespace ServeAndProtect.Core;

/// <summary>
/// Setup choices persisted as they are entered. Passwords, API keys, and tokens are never written here.
/// </summary>
public sealed class SetupIni
{
    public int WizardPage { get; set; }
    public bool FirstRunComplete { get; set; }
    public string AlertEmail { get; set; } = "";
    public string Provider { get; set; } = "Gmail";
    public string OutlookSmtp { get; set; } = "Personal";
    public string OutlookClientId { get; set; } = "";
    public List<string> CheckedExecutables { get; set; } = new();
    public List<string> ControlledFolderAllowedByUser { get; set; } = new();
    public bool ControlledFolderAccessWanted { get; set; } = true;
    public bool RecommendedAsrWanted { get; set; } = true;
    public List<string> AiProvidersChecked { get; set; } = new();
    public string GrokModel { get; set; } = "";
    public string ChatGptModel { get; set; } = "";
    public string ClaudeModel { get; set; } = "";
    public bool EmailOnlyOnMalware { get; set; } = true;
    public bool SnapshotsEnabled { get; set; } = true;
    public int SnapshotRetentionDays { get; set; } = SnapshotRetention.DefaultDays;
    public int SnapshotMaxCount { get; set; } = SnapshotRetention.DefaultMaxCount;
    public int SchemaVersion { get; set; } = SettingsMigrator.CurrentSchema;
    public bool CheckForUpdatesDaily { get; set; } = true;
    public bool IncludePrereleaseUpdates { get; set; } = true;
    public bool AutoUpdate { get; set; } = true;
    public string UpdateScheduleMode { get; set; } = "interval";
    public int UpdateIntervalMinutes { get; set; } = UpdateSchedule.DefaultIntervalMinutes;
    public string UpdateDailyTime { get; set; } = "03:00";
    public string UpdateWeeklyDays { get; set; } = "Sunday";
    public string UpdateWeeklyTime { get; set; } = "03:00";
    public bool AiAutoVet { get; set; }
    public string AiAutoVetProvider { get; set; } = "";
    public double AiAutoVetMinConfidence { get; set; } = AutoVetSettings.DefaultMinimumConfidence;

    public SnapshotSettings Snapshots => new(
        SnapshotsEnabled,
        Math.Clamp(SnapshotRetentionDays, 1, 365),
        Math.Clamp(SnapshotMaxCount, 1, 200));

    /// <summary>Models for the engines added after Grok, ChatGPT and Claude, keyed by provider.</summary>
    public Dictionary<AiProvider, string> AiOtherModels { get; set; } = new();

    /// <summary>Base URL overrides (blank = the preset's address).</summary>
    public Dictionary<AiProvider, string> AiBaseUrls { get; set; } = new();

    public string AiModel(AiProvider provider) => provider switch
    {
        AiProvider.Grok => GrokModel,
        AiProvider.ChatGpt => ChatGptModel,
        AiProvider.Claude => ClaudeModel,
        _ => AiOtherModels.TryGetValue(provider, out var model) ? model : "",
    };

    public string AiBaseUrl(AiProvider provider) =>
        AiBaseUrls.TryGetValue(provider, out var url) && !string.IsNullOrWhiteSpace(url) ? url.Trim() : AiPresets.For(provider).BaseUrl;

    public void SetAiBaseUrl(AiProvider provider, string? value)
    {
        var text = (value ?? "").Trim();
        if (text.Length == 0 || AiProtocol.Trimmed(text).Equals(AiProtocol.Trimmed(AiPresets.For(provider).BaseUrl), StringComparison.OrdinalIgnoreCase))
            AiBaseUrls.Remove(provider);
        else
            AiBaseUrls[provider] = text;
    }

    public void SetAiModel(AiProvider provider, string? value)
    {
        var text = value ?? "";
        switch (provider)
        {
            case AiProvider.Grok: GrokModel = text; break;
            case AiProvider.ChatGpt: ChatGptModel = text; break;
            case AiProvider.Claude: ClaudeModel = text; break;
            default: AiOtherModels[provider] = text; break;
        }
    }

    public string ToIni()
    {
        var sections = new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase)
        {
            ["meta"] = new(StringComparer.OrdinalIgnoreCase)
            {
                ["schema"] = Math.Max(SchemaVersion, SettingsMigrator.CurrentSchema).ToString(CultureInfo.InvariantCulture),
            },
            ["setup"] = new(StringComparer.OrdinalIgnoreCase)
            {
                ["wizard_page"] = WizardPage.ToString(CultureInfo.InvariantCulture),
                ["first_run_complete"] = FirstRunComplete ? "true" : "false",
            },
            ["mail"] = new(StringComparer.OrdinalIgnoreCase)
            {
                ["email"] = AlertEmail ?? "",
                ["provider"] = Provider ?? "",
                ["outlook_smtp"] = OutlookSmtp ?? "",
                ["outlook_client_id"] = OutlookClientId ?? "",
            },
            ["defender"] = new(StringComparer.OrdinalIgnoreCase)
            {
                ["controlled_folder_access"] = ControlledFolderAccessWanted ? "true" : "false",
                ["recommended_asr"] = RecommendedAsrWanted ? "true" : "false",
            },
        };
        SettingsIni.WriteList(sections, "programs", "path", CheckedExecutables);
        SettingsIni.WriteList(sections, "controlled_folder_allowed", "path", ControlledFolderAllowedByUser);
        SettingsIni.WriteList(sections, "ai", "provider", AiProvidersChecked);
        sections["ai"]["grok_model"] = GrokModel ?? "";
        sections["ai"]["chatgpt_model"] = ChatGptModel ?? "";
        sections["ai"]["claude_model"] = ClaudeModel ?? "";
        foreach (var (provider, model) in AiOtherModels)
            sections["ai"][AiModelCatalog.SettingKey(provider)] = model ?? "";
        foreach (var (provider, url) in AiBaseUrls)
            sections["ai"][AiModelCatalog.BaseUrlKey(provider)] = url ?? "";
        sections["ai"]["auto_vet"] = AiAutoVet ? "true" : "false";
        sections["ai"]["auto_vet_provider"] = AiAutoVetProvider ?? "";
        sections["ai"]["auto_vet_min_confidence"] = AiAutoVetMinConfidence.ToString("0.00", CultureInfo.InvariantCulture);
        sections["alerts"] = new(StringComparer.OrdinalIgnoreCase)
        {
            [AlertEmailPolicy.IniKey] = EmailOnlyOnMalware ? "true" : "false",
        };
        sections["snapshots"] = new(StringComparer.OrdinalIgnoreCase)
        {
            ["enabled"] = SnapshotsEnabled ? "true" : "false",
            ["retention_days"] = SnapshotRetentionDays.ToString(CultureInfo.InvariantCulture),
            ["max_count"] = SnapshotMaxCount.ToString(CultureInfo.InvariantCulture),
        };
        sections["updates"] = new(StringComparer.OrdinalIgnoreCase)
        {
            ["check_daily"] = CheckForUpdatesDaily ? "true" : "false",
            ["include_prereleases"] = IncludePrereleaseUpdates ? "true" : "false",
            ["auto_update"] = AutoUpdate ? "true" : "false",
            ["schedule_mode"] = UpdateSchedule.FormatMode(UpdateSchedule.ParseMode(UpdateScheduleMode)),
            ["interval_minutes"] = UpdateSchedule.ClampInterval(UpdateIntervalMinutes).ToString(CultureInfo.InvariantCulture),
            ["daily_time"] = UpdateSchedule.FormatTime(UpdateSchedule.ParseTime(UpdateDailyTime, UpdateSchedule.DefaultClockTime)),
            ["weekly_days"] = UpdateSchedule.FormatDays(UpdateSchedule.ParseDays(UpdateWeeklyDays)),
            ["weekly_time"] = UpdateSchedule.FormatTime(UpdateSchedule.ParseTime(UpdateWeeklyTime, UpdateSchedule.DefaultClockTime)),
        };
        return SettingsIni.Write(sections);
    }

    public static SetupIni FromIni(string text)
    {
        var sections = SettingsIni.Parse(text);
        var setup = SettingsIni.Section(sections, "setup");
        var mail = SettingsIni.Section(sections, "mail");
        var defender = SettingsIni.Section(sections, "defender");
        return new SetupIni
        {
            WizardPage = SettingsIni.Int(setup, "wizard_page"),
            FirstRunComplete = SettingsIni.Bool(setup, "first_run_complete"),
            AlertEmail = SettingsIni.Get(mail, "email"),
            Provider = SettingsIni.Get(mail, "provider", "Gmail"),
            OutlookSmtp = SettingsIni.Get(mail, "outlook_smtp", "Personal"),
            OutlookClientId = SettingsIni.Get(mail, "outlook_client_id"),
            ControlledFolderAccessWanted = SettingsIni.Bool(defender, "controlled_folder_access", true),
            RecommendedAsrWanted = SettingsIni.Bool(defender, "recommended_asr", true),
            CheckedExecutables = SettingsIni.ReadList(sections, "programs", "path"),
            ControlledFolderAllowedByUser = SettingsIni.ReadList(sections, "controlled_folder_allowed", "path"),
            AiProvidersChecked = SettingsIni.ReadList(sections, "ai", "provider"),
            GrokModel = SettingsIni.Get(SettingsIni.Section(sections, "ai"), "grok_model"),
            ChatGptModel = SettingsIni.Get(SettingsIni.Section(sections, "ai"), "chatgpt_model"),
            ClaudeModel = SettingsIni.Get(SettingsIni.Section(sections, "ai"), "claude_model"),
            AiOtherModels = AiProviderCatalog.All
                .Where(provider => provider is not (AiProvider.Grok or AiProvider.ChatGpt or AiProvider.Claude))
                .Select(provider => (provider, SettingsIni.Get(SettingsIni.Section(sections, "ai"), AiModelCatalog.SettingKey(provider))))
                .Where(pair => pair.Item2.Length > 0)
                .ToDictionary(pair => pair.provider, pair => pair.Item2),
            AiBaseUrls = AiProviderCatalog.All
                .Select(provider => (provider, SettingsIni.Get(SettingsIni.Section(sections, "ai"), AiModelCatalog.BaseUrlKey(provider))))
                .Where(pair => pair.Item2.Length > 0)
                .ToDictionary(pair => pair.provider, pair => pair.Item2),
            AiAutoVet = SettingsIni.Bool(SettingsIni.Section(sections, "ai"), "auto_vet", false),
            AiAutoVetProvider = SettingsIni.Get(SettingsIni.Section(sections, "ai"), "auto_vet_provider"),
            AiAutoVetMinConfidence = double.TryParse(SettingsIni.Get(SettingsIni.Section(sections, "ai"), "auto_vet_min_confidence"), NumberStyles.Float, CultureInfo.InvariantCulture, out var minimum) ? minimum : AutoVetSettings.DefaultMinimumConfidence,
            EmailOnlyOnMalware = SettingsIni.Bool(SettingsIni.Section(sections, "alerts"), AlertEmailPolicy.IniKey, true),
            SnapshotsEnabled = SettingsIni.Bool(SettingsIni.Section(sections, "snapshots"), "enabled", true),
            SnapshotRetentionDays = SettingsIni.Int(SettingsIni.Section(sections, "snapshots"), "retention_days", SnapshotRetention.DefaultDays),
            SnapshotMaxCount = SettingsIni.Int(SettingsIni.Section(sections, "snapshots"), "max_count", SnapshotRetention.DefaultMaxCount),
            SchemaVersion = SettingsIni.Int(SettingsIni.Section(sections, "meta"), "schema", 1),
            CheckForUpdatesDaily = SettingsIni.Bool(SettingsIni.Section(sections, "updates"), "check_daily", true),
            IncludePrereleaseUpdates = SettingsIni.Bool(SettingsIni.Section(sections, "updates"), "include_prereleases", true),
            AutoUpdate = SettingsIni.Bool(SettingsIni.Section(sections, "updates"), "auto_update", true),
            UpdateScheduleMode = SettingsIni.Get(SettingsIni.Section(sections, "updates"), "schedule_mode", "interval"),
            UpdateIntervalMinutes = SettingsIni.Int(SettingsIni.Section(sections, "updates"), "interval_minutes", UpdateSchedule.DefaultIntervalMinutes),
            UpdateDailyTime = SettingsIni.Get(SettingsIni.Section(sections, "updates"), "daily_time", "03:00"),
            UpdateWeeklyDays = SettingsIni.Get(SettingsIni.Section(sections, "updates"), "weekly_days", "Sunday"),
            UpdateWeeklyTime = SettingsIni.Get(SettingsIni.Section(sections, "updates"), "weekly_time", "03:00"),
        };
    }
}

public static class SettingsIni
{
    private static readonly string[] SecretKeyParts =
    [
        "password", "passwd", "secret", "token", "refresh", "apikey", "api_key", "app_password",
        "gmail_app", "msal", "private_key", "credential",
    ];

    public static bool IsSecretKey(string? key)
    {
        if (string.IsNullOrWhiteSpace(key))
            return false;
        var name = key.Trim();
        return SecretKeyParts.Any(part => name.Contains(part, StringComparison.OrdinalIgnoreCase));
    }

    public static Dictionary<string, Dictionary<string, string>> Parse(string text)
    {
        var sections = new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
        var current = "setup";
        if (string.IsNullOrEmpty(text))
            return sections;

        foreach (var raw in text.Replace("\r\n", "\n").Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';'))
                continue;
            if (line.StartsWith('[') && line.EndsWith(']') && line.Length >= 2)
            {
                current = line[1..^1].Trim();
                if (current.Length == 0)
                    current = "setup";
                continue;
            }

            var eq = line.IndexOf('=');
            if (eq <= 0)
                continue;
            var key = line[..eq].Trim();
            if (key.Length == 0 || IsSecretKey(key) || IsSecretKey(current))
                continue;
            var value = Unescape(line[(eq + 1)..].Trim());
            if (!sections.TryGetValue(current, out var map))
            {
                map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                sections[current] = map;
            }

            map[key] = value;
        }

        return sections;
    }

    public static string Write(IReadOnlyDictionary<string, Dictionary<string, string>> sections)
    {
        var builder = new StringBuilder();
        builder.AppendLine("; Serve and Protect setup choices.");
        foreach (var section in sections)
        {
            if (IsSecretKey(section.Key))
                continue;
            builder.Append('[').Append(section.Key).AppendLine("]");
            foreach (var pair in section.Value)
            {
                if (IsSecretKey(pair.Key))
                    continue;
                builder.Append(pair.Key).Append('=').Append(Escape(pair.Value ?? "")).AppendLine();
            }

            builder.AppendLine();
        }

        return builder.ToString();
    }

    public static void WriteList(Dictionary<string, Dictionary<string, string>> sections, string section, string prefix, IReadOnlyList<string> values)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["count"] = values.Count.ToString(CultureInfo.InvariantCulture),
        };
        for (var i = 0; i < values.Count; i++)
            map[prefix + (i + 1).ToString(CultureInfo.InvariantCulture)] = values[i] ?? "";
        sections[section] = map;
    }

    public static List<string> ReadList(Dictionary<string, Dictionary<string, string>> sections, string section, string prefix)
    {
        var map = Section(sections, section);
        var count = Int(map, "count");
        var list = new List<string>();
        for (var i = 1; i <= count; i++)
        {
            var value = Get(map, prefix + i.ToString(CultureInfo.InvariantCulture));
            if (value.Length > 0)
                list.Add(value);
        }

        if (list.Count == 0)
        {
            foreach (var pair in map.OrderBy(item => item.Key, StringComparer.OrdinalIgnoreCase))
            {
                if (pair.Key.Equals("count", StringComparison.OrdinalIgnoreCase) || IsSecretKey(pair.Key)
                    || !pair.Key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    continue;
                if (pair.Value.Length > 0)
                    list.Add(pair.Value);
            }
        }

        return list;
    }

    public static Dictionary<string, string> Section(Dictionary<string, Dictionary<string, string>> sections, string name) =>
        sections.TryGetValue(name, out var map) ? map : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    public static string Get(Dictionary<string, string> map, string key, string fallback = "") =>
        map.TryGetValue(key, out var value) ? value : fallback;

    public static int Int(Dictionary<string, string> map, string key, int fallback = 0) =>
        int.TryParse(Get(map, key), NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) ? value : fallback;

    public static bool Bool(Dictionary<string, string> map, string key, bool fallback = false)
    {
        var text = Get(map, key);
        if (text.Equals("true", StringComparison.OrdinalIgnoreCase) || text == "1" || text.Equals("yes", StringComparison.OrdinalIgnoreCase))
            return true;
        if (text.Equals("false", StringComparison.OrdinalIgnoreCase) || text == "0" || text.Equals("no", StringComparison.OrdinalIgnoreCase))
            return false;
        return fallback;
    }

    public static string Escape(string value)
    {
        var text = value.Replace("\\", "\\\\").Replace("\r", "\\r").Replace("\n", "\\n");
        if (text.StartsWith(' ') || text.EndsWith(' ') || text.StartsWith('"'))
            return "\"" + text.Replace("\"", "\\\"") + "\"";
        return text;
    }

    public static string Unescape(string value)
    {
        var text = value;
        if (text.Length >= 2 && text.StartsWith('"') && text.EndsWith('"'))
            text = text[1..^1];
        var builder = new StringBuilder();
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '\\' && i + 1 < text.Length)
            {
                builder.Append(text[i + 1] switch
                {
                    'n' => '\n',
                    'r' => '\r',
                    '\\' => '\\',
                    '"' => '"',
                    var other => other,
                });
                i++;
                continue;
            }

            builder.Append(text[i]);
        }

        return builder.ToString();
    }
}
