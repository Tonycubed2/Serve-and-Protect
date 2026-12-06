using System.Globalization;

namespace ServeAndProtect.Core;

public enum ExclusionType
{
    Path,
    Process,
    Extension,
}

public sealed record DefenderExclusion(ExclusionType Type, string Value)
{
    public string Key => Type + "|" + Value;
}

public enum PauseStrategy
{
    /// <summary>Tamper Protection is off: real-time protection can be paused.</summary>
    PauseRealtime,
    /// <summary>
    /// Tamper Protection is on, so Windows ignores DisableRealtimeMonitoring. Exclude only the
    /// running checked program instead, and remove that exclusion when it closes.
    /// </summary>
    ExcludeRunningProgram,
}

/// <summary>
/// Defender exclusions and preference changes. Serve and Protect's own temporary exclusions are
/// recorded so the guard never removes them.
/// </summary>
public static class DefenderGuard
{
    /// <summary>One PowerShell call prints "Path|value", "Process|value" and "Extension|value" lines.</summary>
    public const string ReadExclusionsScript =
        "$p = Get-MpPreference; "
        + "foreach ($v in @($p.ExclusionPath)) { if ($v) { 'Path|' + $v } }; "
        + "foreach ($v in @($p.ExclusionProcess)) { if ($v) { 'Process|' + $v } }; "
        + "foreach ($v in @($p.ExclusionExtension)) { if ($v) { 'Extension|' + $v } }";

    /// <summary>Watched preferences, printed as "Name=value" lines.</summary>
    public static readonly IReadOnlyList<string> WatchedPreferences =
    [
        "DisableRealtimeMonitoring",
        "DisableBehaviorMonitoring",
        "DisableIOAVProtection",
        "DisableScriptScanning",
        "DisableBlockAtFirstSeen",
        "DisableArchiveScanning",
        "DisableIntrusionPreventionSystem",
        "MAPSReporting",
        "SubmitSamplesConsent",
        "PUAProtection",
        "EnableControlledFolderAccess",
        "EnableNetworkProtection",
    ];

    public static string ReadPreferencesScript =>
        "$p = Get-MpPreference; "
        + string.Join("; ", WatchedPreferences.Select(name => "'" + name + "=' + [string]$p." + name));

    /// <summary>
    /// "Admin" exclusion lists are hidden from non-admins and read back as a placeholder text.
    /// Those lines are ignored.
    /// </summary>
    public static IReadOnlyList<DefenderExclusion> ParseExclusions(string? text)
    {
        var list = new List<DefenderExclusion>();
        foreach (var raw in (text ?? "").Split('\n'))
        {
            var line = raw.Trim();
            var bar = line.IndexOf('|');
            if (bar <= 0 || bar == line.Length - 1)
                continue;
            var value = line[(bar + 1)..].Trim();
            if (value.StartsWith("N/A", StringComparison.OrdinalIgnoreCase) && value.Contains("admin", StringComparison.OrdinalIgnoreCase))
                continue;
            if (Enum.TryParse<ExclusionType>(line[..bar], true, out var type))
                list.Add(new DefenderExclusion(type, value));
        }

        return list;
    }

    public static Dictionary<string, string> ParsePreferences(string? text)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in (text ?? "").Split('\n'))
        {
            var line = raw.Trim();
            var eq = line.IndexOf('=');
            if (eq <= 0)
                continue;
            var name = line[..eq];
            if (WatchedPreferences.Contains(name, StringComparer.OrdinalIgnoreCase))
                map[name] = line[(eq + 1)..].Trim();
        }

        return map;
    }

    public static GuardItem ExclusionItem(DefenderExclusion exclusion) =>
        new(GuardKind.DefenderExclusions, exclusion.Key, exclusion.Value, exclusion.Type + " exclusion", "1")
        { Note = exclusion.Type.ToString() };

    public static GuardItem PreferenceItem(string name, string value) =>
        new(GuardKind.DefenderSettings, name, name, value, value);

    public static bool IsOwn(DefenderExclusion exclusion, IEnumerable<string> ownKeys) =>
        ownKeys.Any(key => SameExclusion(key, exclusion.Key));

    public static bool SameExclusion(string left, string right)
    {
        var a = left.Split('|', 2);
        var b = right.Split('|', 2);
        if (a.Length != 2 || b.Length != 2 || !a[0].Equals(b[0], StringComparison.OrdinalIgnoreCase))
            return false;
        return WinPath.SamePath(a[1], b[1]);
    }

    public static string AddExclusionCommand(DefenderExclusion exclusion) =>
        "Add-MpPreference -Exclusion" + exclusion.Type + " " + PowerShellLiteral.SingleQuote(exclusion.Value);

    public static string RemoveExclusionCommand(DefenderExclusion exclusion) =>
        "Remove-MpPreference -Exclusion" + exclusion.Type + " " + PowerShellLiteral.SingleQuote(exclusion.Value);

    public static DefenderExclusion? FromKey(string key)
    {
        var parts = key.Split('|', 2);
        return parts.Length == 2 && Enum.TryParse<ExclusionType>(parts[0], true, out var type)
            ? new DefenderExclusion(type, parts[1])
            : null;
    }

    /// <summary>
    /// True when <paramref name="current"/> is weaker protection than <paramref name="baseline"/>.
    /// </summary>
    public static bool IsWeaker(string name, string? baseline, string? current)
    {
        if (string.Equals(baseline, current, StringComparison.OrdinalIgnoreCase) || current is null)
            return false;
        if (name.StartsWith("Disable", StringComparison.OrdinalIgnoreCase))
            return IsTrue(current) && !IsTrue(baseline);
        var before = Number(baseline);
        var after = Number(current);
        return name switch
        {
            // 0 off, 1 basic, 2 advanced
            "MAPSReporting" => after < before,
            // 0 always prompt, 1 send safe, 2 never, 3 send all
            "SubmitSamplesConsent" => after == 2 && before != 2,
            // 0 off, 1 on, 2 audit
            "PUAProtection" or "EnableControlledFolderAccess" or "EnableNetworkProtection" => before == 1 && after != 1,
            _ => false,
        };
    }

    public static string SetPreferenceCommand(string name, string value)
    {
        if (!WatchedPreferences.Contains(name, StringComparer.OrdinalIgnoreCase))
            throw new ArgumentException("Not a watched preference.", nameof(name));
        var literal = name.StartsWith("Disable", StringComparison.OrdinalIgnoreCase)
            ? (IsTrue(value) ? "$true" : "$false")
            : Number(value).ToString(CultureInfo.InvariantCulture);
        return "Set-MpPreference -" + name + " " + literal;
    }

    public static PauseStrategy ChoosePauseStrategy(bool? tamperProtected) =>
        tamperProtected == false ? PauseStrategy.PauseRealtime : PauseStrategy.ExcludeRunningProgram;

    public const string TamperExplanation =
        "Tamper Protection is on. Windows ignores any program that asks to turn real-time protection off, which is good. "
        + "So while a checked program is running, Serve and Protect asks Defender to skip only that program's files instead, and removes that exclusion as soon as the program closes. "
        + "Everything else on the PC stays scanned.";

    public const string ReadTamperScript =
        "if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { (Get-MpComputerStatus).IsTamperProtected } else { 'unavailable' }";

    public const string TamperSettingsUri = "windowsdefender://threatsettings";

    public static bool? ParseBool(string? text)
    {
        foreach (var raw in (text ?? "").Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            var value = raw.Trim();
            if (value.Equals("True", StringComparison.OrdinalIgnoreCase) || value == "1")
                return true;
            if (value.Equals("False", StringComparison.OrdinalIgnoreCase) || value == "0")
                return false;
        }

        return null;
    }

    /// <summary>
    /// Get-MpComputerStatus.IsTamperProtected can be False while the TamperProtection registry
    /// value is still non-zero and Windows refuses DisableRealtimeMonitoring. Any non-zero
    /// registry value is treated as protected.
    /// </summary>
    public static bool? InterpretTamper(bool? statusFlag, int? registryValue)
    {
        if (statusFlag == true)
            return true;
        if (registryValue is > 0)
            return true;
        if (statusFlag == false && (registryValue is null or 0))
            return false;
        return statusFlag;
    }

    private static bool IsTrue(string? value) =>
        (value ?? "").Trim().Equals("True", StringComparison.OrdinalIgnoreCase) || (value ?? "").Trim() == "1";

    private static int Number(string? value)
    {
        var text = (value ?? "").Trim();
        if (int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var number))
            return number;
        return text.ToLowerInvariant() switch
        {
            "enabled" => 1,
            "disabled" => 0,
            "auditmode" => 2,
            "true" => 1,
            "false" => 0,
            _ => 0,
        };
    }
}
