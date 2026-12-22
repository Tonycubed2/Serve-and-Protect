using System.Globalization;

namespace ServeAndProtect.Core;

public sealed record SettingsMigrationResult(string Text, int FromVersion, int ToVersion, IReadOnlyList<string> Changes)
{
    public bool Changed => Changes.Count > 0;
}

/// <summary>
/// settings.ini carries [meta] schema=N. Each step moves a file one version forward and never drops a
/// user's choice. A file from a newer build is left alone.
/// </summary>
public static class SettingsMigrator
{
    public const int CurrentSchema = 4;

    public static int SchemaOf(string text)
    {
        var sections = SettingsIni.Parse(text);
        var meta = SettingsIni.Section(sections, "meta");
        return SettingsIni.Int(meta, "schema", 1);
    }

    public static SettingsMigrationResult Migrate(string? text)
    {
        var source = text ?? "";
        var sections = SettingsIni.Parse(source);
        var from = SettingsIni.Int(SettingsIni.Section(sections, "meta"), "schema", 1);
        var changes = new List<string>();
        if (from > CurrentSchema)
            return new SettingsMigrationResult(source, from, from, changes);

        var version = from;
        if (version < 2)
        {
            // 0.4.x and earlier had no [meta] or [updates]. Snapshots and the malware-only mail rule
            // arrived during 0.4.x, so their defaults are filled in only when missing.
            Ensure(sections, "alerts", AlertEmailPolicy.IniKey, "true", changes);
            Ensure(sections, "snapshots", "enabled", "true", changes);
            Ensure(sections, "snapshots", "retention_days", SnapshotRetention.DefaultDays.ToString(CultureInfo.InvariantCulture), changes);
            Ensure(sections, "snapshots", "max_count", SnapshotRetention.DefaultMaxCount.ToString(CultureInfo.InvariantCulture), changes);
            Ensure(sections, "updates", "check_daily", "true", changes);
            Ensure(sections, "updates", "include_prereleases", "true", changes);
            Ensure(sections, "ai", "auto_vet", "false", changes);
            version = 2;
        }

        if (version < 3)
        {
            // 0.5.13 checks GitHub every hour and installs a verified newer release in the background.
            Ensure(sections, "updates", "auto_update", "true", changes);
            version = 3;
        }

        if (version < 4)
        {
            // 0.5.14 lets the user pick the automatic update schedule. Hourly remains the default.
            Ensure(sections, "updates", "schedule_mode", "interval", changes);
            Ensure(sections, "updates", "interval_minutes", UpdateSchedule.DefaultIntervalMinutes.ToString(CultureInfo.InvariantCulture), changes);
            Ensure(sections, "updates", "daily_time", "03:00", changes);
            Ensure(sections, "updates", "weekly_days", "Sunday", changes);
            Ensure(sections, "updates", "weekly_time", "03:00", changes);
            version = 4;
        }

        if (version != from || !SettingsIni.Section(sections, "meta").ContainsKey("schema"))
        {
            Set(sections, "meta", "schema", version.ToString(CultureInfo.InvariantCulture));
            changes.Add("schema " + from + " -> " + version);
        }

        return changes.Count == 0
            ? new SettingsMigrationResult(source, from, version, changes)
            : new SettingsMigrationResult(SettingsIni.Write(sections), from, version, changes);
    }

    private static void Ensure(Dictionary<string, Dictionary<string, string>> sections, string section, string key, string value, List<string> changes)
    {
        if (!sections.TryGetValue(section, out var values))
        {
            values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            sections[section] = values;
        }

        if (values.ContainsKey(key))
            return;
        values[key] = value;
        changes.Add("added [" + section + "] " + key + "=" + value);
    }

    private static void Set(Dictionary<string, Dictionary<string, string>> sections, string section, string key, string value)
    {
        if (!sections.TryGetValue(section, out var values))
        {
            values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            sections[section] = values;
        }

        values[key] = value;
    }
}
