namespace ServeAndProtect.Core;

/// <summary>
/// Image File Execution Options and SilentProcessExit values that make Windows start another program
/// instead of, or after, the one that was asked for.
/// </summary>
public static class IfeoGuard
{
    public const string IfeoPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    public const string IfeoWowPath = @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    public const string SilentExitPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";

    public static IReadOnlyList<string> IfeoValues { get; } = ["Debugger", "GlobalFlag"];

    public static IReadOnlyList<string> SilentExitValues { get; } = ["MonitorProcess", "ReportingMode"];

    public static bool IsWatchedValue(string root, string valueName) =>
        root.Equals(SilentExitPath, StringComparison.OrdinalIgnoreCase)
            ? SilentExitValues.Contains(valueName, StringComparer.OrdinalIgnoreCase)
            : IfeoValues.Contains(valueName, StringComparer.OrdinalIgnoreCase);

    /// <summary>Key is "root|program|value".</summary>
    public static string Key(string root, string program, string valueName) => root + "|" + program + "|" + valueName;

    public static (string Root, string Program, string Value) ParseKey(string key)
    {
        var parts = key.Split('|');
        return parts.Length == 3 ? (parts[0], parts[1], parts[2]) : ("", "", "");
    }

    public static GuardItem ToItem(string root, string program, string valueName, string data) =>
        new(GuardKind.DebuggerHijack, Key(root, program, valueName), program + " → " + valueName, data, data)
        {
            Note = root.Equals(SilentExitPath, StringComparison.OrdinalIgnoreCase) ? "SilentProcessExit" : root.Contains("WOW6432Node", StringComparison.OrdinalIgnoreCase) ? "IFEO (32-bit)" : "IFEO",
        };

    public static bool IsKnownRoot(string root) =>
        root.Equals(IfeoPath, StringComparison.OrdinalIgnoreCase)
        || root.Equals(IfeoWowPath, StringComparison.OrdinalIgnoreCase)
        || root.Equals(SilentExitPath, StringComparison.OrdinalIgnoreCase);

    public static bool IsSafeProgramName(string program) =>
        program.Length is > 0 and < 128 && program.IndexOfAny(['\\', '/', '|', '"', '\r', '\n']) < 0;

    public static string Explain(string program, string valueName, string data) => valueName.ToLowerInvariant() switch
    {
        "debugger" => "Windows will start \"" + data + "\" every time " + program + " is launched. Malware uses this to hijack programs or block security tools.",
        "globalflag" => "A GlobalFlag on " + program + " can turn on silent process-exit monitoring, which starts another program when " + program + " closes.",
        "monitorprocess" => "Windows will start \"" + data + "\" when " + program + " exits.",
        _ => valueName + " was set for " + program + ".",
    };
}
