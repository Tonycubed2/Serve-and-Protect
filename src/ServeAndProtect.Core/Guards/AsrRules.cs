using System.Globalization;

namespace ServeAndProtect.Core;

/// <summary>Defender attack surface reduction modes. Values match Set-MpPreference AttackSurfaceReductionRules_Actions.</summary>
public enum AsrMode
{
    Off = 0,
    Block = 1,
    Audit = 2,
    Warn = 6,
}

public sealed record AsrRule(string Id, string Name, AsrMode Recommended, string Why);

public sealed record DefenderEvent(DateTimeOffset Time, int EventId, string? Path, string? Target, string? RuleId);

/// <summary>
/// The attack surface reduction rules Serve and Protect turns on. GUIDs are the official ones from
/// Microsoft's "Attack surface reduction rules reference".
/// </summary>
public static class AsrRules
{
    public static IReadOnlyList<AsrRule> Recommended { get; } =
    [
        new("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "Block credential stealing from the Windows local security authority subsystem (lsass.exe)", AsrMode.Block, "Stops password-dumping tools."),
        new("d4f940ab-401b-4efc-aadc-ad5f3c50688a", "Block all Office applications from creating child processes", AsrMode.Block, "A malicious document cannot start PowerShell or a downloaded program."),
        new("3b576869-a4ec-4529-8536-b80a7769e899", "Block Office applications from creating executable content", AsrMode.Block, "Office cannot drop .exe files."),
        new("75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "Block Office applications from injecting code into other processes", AsrMode.Block, "Office macros cannot hide inside other programs."),
        new("5beb7efe-fd9a-4556-801d-275e5ffc04cc", "Block execution of potentially obfuscated scripts", AsrMode.Block, "Stops scrambled scripts that hide what they do."),
        new("d3e037e1-3eb8-44c8-a917-57927947596d", "Block JavaScript or VBScript from launching downloaded executable content", AsrMode.Block, "Stops script droppers."),
        new("be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "Block executable content from email client and webmail", AsrMode.Block, "Programs attached to email cannot run straight from the mail."),
        new("b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", "Block untrusted and unsigned processes that run from USB", AsrMode.Block, "Unsigned programs on USB drives cannot run."),
        new("c1db55ab-c21a-4637-bb3f-a12568109d35", "Use advanced protection against ransomware", AsrMode.Block, "Defender's cloud checks for ransomware-like programs. It can block a rare unsigned tool; switch it to Audit if that happens."),
        new("e6db77e5-3df2-4cf1-b95a-636979351e5b", "Block persistence through WMI event subscription", AsrMode.Block, "Stops a hidden way to restart malware."),
        new("56a863a9-875e-4185-98a7-b882c64b5ce5", "Block abuse of exploited vulnerable signed drivers", AsrMode.Block, "Stops known-vulnerable drivers used to kill antivirus."),
        new("d1e49aac-8f56-4280-b9ba-993a6d77406c", "Block process creations originating from PSExec and WMI commands", AsrMode.Audit, "Audit only: some management and mod tools use WMI, so this only records what it would block."),
    ];

    public static AsrRule? Find(string id) =>
        Recommended.FirstOrDefault(rule => rule.Id.Equals(id.Trim(), StringComparison.OrdinalIgnoreCase));

    public static bool IsValidId(string id) =>
        Guid.TryParse(id, out _) && id.Trim().Length == 36;

    /// <summary>Prints "guid=action" lines.</summary>
    public const string ReadScript =
        "$p = Get-MpPreference; $ids = @($p.AttackSurfaceReductionRules_Ids); $acts = @($p.AttackSurfaceReductionRules_Actions); "
        + "for ($i = 0; $i -lt $ids.Count; $i++) { if ($ids[$i]) { $ids[$i] + '=' + $acts[$i] } }";

    public static Dictionary<string, AsrMode> ParseState(string? text)
    {
        var map = new Dictionary<string, AsrMode>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in (text ?? "").Split('\n'))
        {
            var line = raw.Trim();
            var eq = line.IndexOf('=');
            if (eq <= 0)
                continue;
            var id = line[..eq].Trim().ToLowerInvariant();
            if (!IsValidId(id))
                continue;
            var action = line[(eq + 1)..].Trim();
            map[id] = int.TryParse(action, NumberStyles.Integer, CultureInfo.InvariantCulture, out var number) && Enum.IsDefined(typeof(AsrMode), number)
                ? (AsrMode)number
                : action.ToLowerInvariant() switch
                {
                    "enabled" or "block" => AsrMode.Block,
                    "auditmode" or "audit" => AsrMode.Audit,
                    "warn" => AsrMode.Warn,
                    _ => AsrMode.Off,
                };
        }

        return map;
    }

    public static AsrMode ModeOf(IReadOnlyDictionary<string, AsrMode> state, string id) =>
        state.TryGetValue(id.ToLowerInvariant(), out var mode) ? mode : AsrMode.Off;

    public static string SetCommand(string id, AsrMode mode)
    {
        if (!IsValidId(id))
            throw new ArgumentException("Not an ASR rule GUID.", nameof(id));
        var action = mode switch
        {
            AsrMode.Block => "Enabled",
            AsrMode.Audit => "AuditMode",
            AsrMode.Warn => "Warn",
            _ => "Disabled",
        };
        return "Add-MpPreference -AttackSurfaceReductionRules_Ids " + id.ToLowerInvariant() + " -AttackSurfaceReductionRules_Actions " + action;
    }

    public static string ApplyRecommendedScript() =>
        string.Join("; ", Recommended.Select(rule => SetCommand(rule.Id, rule.Recommended)));

    public static string Describe(AsrMode mode) => mode switch
    {
        AsrMode.Block => "On (block)",
        AsrMode.Audit => "Audit only",
        AsrMode.Warn => "Warn",
        _ => "Off",
    };

    /// <summary>
    /// Reads Defender events printed as "time|id|path|target|ruleId" lines by <see cref="EventScript"/>.
    /// 1121 is an ASR block, 1122 an ASR audit, 1123 a Controlled Folder Access block.
    /// </summary>
    public static IReadOnlyList<DefenderEvent> ParseEvents(string? text)
    {
        var list = new List<DefenderEvent>();
        foreach (var raw in (text ?? "").Split('\n'))
        {
            var parts = raw.Trim().Split('|');
            if (parts.Length < 2)
                continue;
            if (!DateTimeOffset.TryParse(parts[0], CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var time))
                continue;
            if (!int.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var id))
                continue;
            list.Add(new DefenderEvent(
                time,
                id,
                parts.Length > 2 && parts[2].Length > 0 ? parts[2] : null,
                parts.Length > 3 && parts[3].Length > 0 ? parts[3] : null,
                parts.Length > 4 && parts[4].Length > 0 ? parts[4].ToLowerInvariant() : null));
        }

        return list;
    }

    /// <summary>
    /// PowerShell that prints recent Defender events. The event data names are Defender's own:
    /// "Process Name", "Path" and "ID".
    /// </summary>
    public static string EventScript(IEnumerable<int> ids, int max)
    {
        var idList = string.Join(",", ids.Select(id => id.ToString(CultureInfo.InvariantCulture)));
        return "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=" + idList + "} -MaxEvents "
            + max.ToString(CultureInfo.InvariantCulture)
            + " -ErrorAction SilentlyContinue | ForEach-Object { $x = [xml]$_.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }; "
            + "$_.TimeCreated.ToString('o') + '|' + $_.Id + '|' + $d['Process Name'] + '|' + $d['Path'] + '|' + $d['ID'] }";
    }
}

public static class ControlledFolderAccess
{
    public const int BlockEventId = 1123;
    public const int AuditEventId = 1124;

    public const string ReadFoldersScript =
        "$p = Get-MpPreference; foreach ($v in @($p.ControlledFolderAccessProtectedFolders)) { if ($v) { 'Folder|' + $v } }; "
        + "foreach ($v in @($p.ControlledFolderAccessAllowedApplications)) { if ($v) { 'Allowed|' + $v } }";

    public static (IReadOnlyList<string> Folders, IReadOnlyList<string> Allowed) ParseFolders(string? text)
    {
        var folders = new List<string>();
        var allowed = new List<string>();
        foreach (var raw in (text ?? "").Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("Folder|", StringComparison.OrdinalIgnoreCase))
                folders.Add(line[7..]);
            else if (line.StartsWith("Allowed|", StringComparison.OrdinalIgnoreCase))
                allowed.Add(line[8..]);
        }

        return (folders, allowed);
    }

    /// <summary>
    /// The programs to offer for allowing: the checked game programs plus a found Mod Organizer.
    /// Already-allowed programs are not offered twice.
    /// </summary>
    public static IReadOnlyList<string> SuggestAllowed(IEnumerable<string> checkedPrograms, IEnumerable<string> installedPrograms, IEnumerable<string> alreadyAllowed)
    {
        var allowed = alreadyAllowed.ToList();
        var result = new List<string>();
        foreach (var path in checkedPrograms.Concat(installedPrograms.Where(IsModManager)))
        {
            if (string.IsNullOrWhiteSpace(path))
                continue;
            if (allowed.Any(item => WinPath.SamePath(item, path)) || result.Any(item => WinPath.SamePath(item, path)))
                continue;
            result.Add(path);
        }

        return result;
    }

    public static bool IsModManager(string? path) =>
        WinPath.FileName(path) is "modorganizer.exe" or "vortex.exe";

    public const string DefaultFoldersNote =
        "Windows always protects Documents, Pictures, Videos, Music, Desktop and Favorites. Folders listed here are extra ones.";
}
